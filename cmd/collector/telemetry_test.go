// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func parseCanonicalLogLines(t *testing.T, stderr string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range strings.Split(stderr, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "{") {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
			t.Fatalf("invalid JSON log line on stderr: %v\nline=%q", err, trimmed)
		}
		entries = append(entries, entry)
	}
	return entries
}

func assertStrictPureJSONStdout(t *testing.T, stdout []byte) stdioPagedResult {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(stdout))
	dec.DisallowUnknownFields()
	var decoded stdioPagedResult
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("stdout is not pure collector.Result JSON: %v\nstdout=%s", err, string(stdout))
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		t.Fatalf("stdout contains trailing JSON token %+v", trailing)
	}
	return decoded
}

func spanAttrMap(attrs []attribute.KeyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}

func TestLiveStdioTelemetryRelaySpansAndRequestTraceContext(t *testing.T) {
	t.Parallel()

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	const liveToken = "cf-tel-token-secret"
	const liveRedactionKey = "cf-tel-redaction-secret"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-tel"}}},
			})
		case "/zones/z-1/settings":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{{"id": "ssl", "value": "strict"}}})
		case "/zones/z-1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{
						"id": "rec-txt", "name": "example.com", "type": "TXT",
						"content": "v=spf1 include:_spf.example.com ~all", "proxied": false, "proxiable": false, "ttl": 300,
					},
				},
			})
		case "/accounts/acct-tel/access/apps":
			w.WriteHeader(http.StatusForbidden)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return liveToken, true
		case redactionKeyEnv:
			return liveRedactionKey, true
		default:
			return "", false
		}
	}

	req := sdk.Request{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config: map[string]any{
			"account_id": "acct-tel",
			"base_url":   srv.URL,
		},
		TraceContext: &sdk.TraceContext{
			Traceparent: "00-" + wantTraceID + "-" + parentSpanID + "-01",
			Tracestate:  "eshu=active",
		},
	}

	recorder := tracetest.NewSpanRecorder()
	var stdin, stdout, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatal(err)
	}
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, liveEnv, runOptions{
		cacheDir:               filepath.Join(t.TempDir(), "cache"),
		disableGlobalProviders: true,
		spanProcessor:          recorder,
	}); err != nil {
		t.Fatalf("runWithOptions(--sdk-stdio) error = %v\nstderr=%s", err, stderr.String())
	}

	// Stdout must be strictly pure JSON and carry all 5 eshu_dp_cloudflare_* metrics in Result.Telemetry.
	res := assertStrictPureJSONStdout(t, stdout.Bytes())
	if res.Telemetry == nil {
		t.Fatalf("Result.Telemetry = nil, want populated delta\nstderr=%s", stderr.String())
	}
	if err := res.Telemetry.Validate(); err != nil {
		t.Fatalf("Result.Telemetry.Validate() error = %v", err)
	}

	seen := make(map[string]bool)
	for _, c := range res.Telemetry.Counters {
		seen[c.Name] = true
	}
	for _, h := range res.Telemetry.Histograms {
		seen[h.Name] = true
	}
	for _, want := range []string{
		"eshu_dp_cloudflare_claims_total",
		"eshu_dp_cloudflare_facts_emitted_total",
		"eshu_dp_cloudflare_warnings_total",
		"eshu_dp_cloudflare_redactions_total",
		"eshu_dp_cloudflare_claim_duration_seconds",
	} {
		if !seen[want] {
			t.Errorf("Result.Telemetry missing %q (got: %+v)", want, res.Telemetry)
		}
	}

	// Metrics must NOT be dropped on stderr.
	if strings.Contains(stderr.String(), "collector metrics:") {
		t.Fatalf("stderr unexpectedly contains legacy collector metrics dump:\n%s", stderr.String())
	}

	// Verify spans post-shutdown via tracetest.SpanRecorder.
	ended := recorder.Ended()
	var collectSpanID string
	var apiSpanCount int
	var degradedAccessSpan bool
	for _, sp := range ended {
		if sp.SpanContext().TraceID().String() != wantTraceID {
			t.Errorf("span %q trace_id = %s, want %s", sp.Name(), sp.SpanContext().TraceID().String(), wantTraceID)
		}
		attrs := spanAttrMap(sp.Attributes())
		for k, v := range attrs {
			if strings.Contains(v, liveToken) || strings.Contains(v, liveRedactionKey) || strings.Contains(v, "acct-tel") {
				t.Errorf("span %q attribute %q leaked sensitive/high-cardinality value %q", sp.Name(), k, v)
			}
		}
		switch sp.Name() {
		case cloudflare.SpanCollect:
			collectSpanID = sp.SpanContext().SpanID().String()
			if sp.Parent().SpanID().String() != parentSpanID {
				t.Errorf("cloudflare.collect parent span = %s, want %s", sp.Parent().SpanID().String(), parentSpanID)
			}
			if attrs["cloudflare.mode"] != "live" || attrs["cloudflare.outcome"] != "partial" {
				t.Errorf("cloudflare.collect attrs = %v, want mode=live outcome=partial", attrs)
			}
		case cloudflare.SpanAPI:
			apiSpanCount++
			if attrs["cloudflare.operation"] == "list_access_apps" && attrs["cloudflare.outcome"] == "degraded" && attrs["http.response.status_code"] == "403" {
				degradedAccessSpan = true
			}
		}
	}
	if collectSpanID == "" {
		t.Fatalf("missing %q span in recorder (ended=%d)", cloudflare.SpanCollect, len(ended))
	}
	if apiSpanCount == 0 || !degradedAccessSpan {
		t.Fatalf("expected cloudflare.api spans including 403 degraded list_access_apps (apiSpanCount=%d degraded=%v)", apiSpanCount, degradedAccessSpan)
	}
	for _, sp := range ended {
		if sp.Name() == cloudflare.SpanAPI && sp.Parent().SpanID().String() != collectSpanID {
			t.Errorf("cloudflare.api span parent = %s, want cloudflare.collect span %s", sp.Parent().SpanID().String(), collectSpanID)
		}
	}

	// Canonical telemetrycontract JSON logs on stderr must inherit trace_id and include service metadata.
	logs := parseCanonicalLogLines(t, stderr.String())
	foundClaimLog := false
	for _, entry := range logs {
		if entry["message"] == "cloudflare claim collected" {
			foundClaimLog = true
			if entry["trace_id"] != wantTraceID {
				t.Fatalf("claim log trace_id = %v, want %s", entry["trace_id"], wantTraceID)
			}
			if entry["span_id"] != collectSpanID {
				t.Fatalf("claim log span_id = %v, want %s", entry["span_id"], collectSpanID)
			}
			if entry["service_name"] != collectorServiceName {
				t.Fatalf("claim log service_name = %v, want %s", entry["service_name"], collectorServiceName)
			}
			if entry["service_namespace"] != telemetrycontract.DefaultServiceNamespace {
				t.Fatalf("claim log service_namespace = %v, want %s", entry["service_namespace"], telemetrycontract.DefaultServiceNamespace)
			}
			if entry["component"] != collector.ComponentID || entry["runtime_role"] != "collector" {
				t.Fatalf("claim log component/runtime_role = %v/%v", entry["component"], entry["runtime_role"])
			}
			if entry["severity_text"] != "INFO" || entry["timestamp"] == nil || entry["severity_number"] == nil {
				t.Fatalf("claim log missing canonical fields: %+v", entry)
			}
		}
	}
	if !foundClaimLog {
		t.Fatalf("stderr missing canonical 'cloudflare claim collected' log:\n%s", stderr.String())
	}
}

func TestEnvTraceparentFallbackInFileAndStdioModes(t *testing.T) {
	const wantTraceID = "11111111111111111111111111111111"
	const parentSpanID = "2222222222222222"
	t.Setenv("TRACEPARENT", "00-"+wantTraceID+"-"+parentSpanID+"-01")
	t.Setenv("TRACESTATE", "vendor=env")

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	req := sdk.Request{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config: map[string]any{
			"source": map[string]any{"input": fixture},
		},
	}

	recorder := tracetest.NewSpanRecorder()
	var stdin, stdout, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatal(err)
	}
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil, runOptions{
		cacheDir:               filepath.Join(t.TempDir(), "cache"),
		disableGlobalProviders: true,
		spanProcessor:          recorder,
	}); err != nil {
		t.Fatalf("runWithOptions(--sdk-stdio env traceparent) error = %v\nstderr=%s", err, stderr.String())
	}
	res := assertStrictPureJSONStdout(t, stdout.Bytes())
	if res.Telemetry == nil {
		t.Fatal("Result.Telemetry = nil")
	}
	if len(recorder.Ended()) != 1 || recorder.Ended()[0].SpanContext().TraceID().String() != wantTraceID {
		t.Fatalf("env fallback spans = %d, want 1 span under trace %s", len(recorder.Ended()), wantTraceID)
	}
	logs := parseCanonicalLogLines(t, stderr.String())
	found := false
	for _, entry := range logs {
		if entry["message"] == "cloudflare claim collected" {
			found = true
			if entry["trace_id"] != wantTraceID {
				t.Fatalf("env fallback trace_id = %v, want %s", entry["trace_id"], wantTraceID)
			}
		}
	}
	if !found {
		t.Fatalf("missing canonical claim log in stderr:\n%s", stderr.String())
	}

	// File mode (--input) also extracts TRACEPARENT from env and emits Result.Telemetry.
	fileRecorder := tracetest.NewSpanRecorder()
	var fOut, fErr bytes.Buffer
	if err := runWithOptions([]string{"--input", fixture}, strings.NewReader(""), &fOut, &fErr, nil, runOptions{
		disableGlobalProviders: true,
		spanProcessor:          fileRecorder,
	}); err != nil {
		t.Fatalf("runWithOptions(--input) error = %v", err)
	}
	fRes := assertStrictPureJSONStdout(t, fOut.Bytes())
	if fRes.Telemetry == nil {
		t.Fatal("file mode Result.Telemetry = nil")
	}
	if len(fileRecorder.Ended()) != 1 || fileRecorder.Ended()[0].SpanContext().TraceID().String() != wantTraceID {
		t.Fatalf("file mode spans = %d, want 1 span under trace %s", len(fileRecorder.Ended()), wantTraceID)
	}
}

func TestTraceContextValidationAndErrorSpanStatus(t *testing.T) {
	t.Parallel()

	// trace_context is rejected on v1alpha1 and on malformed traceparent.
	for _, raw := range []string{
		`{"protocol_version":"collector-sdk/v1alpha1","trace_context":{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},"config":{"source":{"input":"../../testdata/complete.json"}}}`,
		`{"protocol_version":"collector-sdk/v1alpha3","trace_context":{"traceparent":"not-a-valid-traceparent"},"config":{"source":{"input":"../../testdata/complete.json"}}}`,
	} {
		if _, err := parseSDKStdio(strings.NewReader(raw)); err == nil {
			t.Errorf("parseSDKStdio(%s) = nil, want error", raw)
		}
	}

	// HTTP 401 records Error status on both cloudflare.api and cloudflare.collect spans.
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()

	recorder := tracetest.NewSpanRecorder()
	req := sdk.Request{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config:          map[string]any{"account_id": "acct-err", "base_url": unauthSrv.URL},
	}
	var stdin, stdout, stderr bytes.Buffer
	_ = json.NewEncoder(&stdin).Encode(req)
	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-tok", true
		case redactionKeyEnv:
			return "cf-key", true
		default:
			return "", false
		}
	}
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, liveEnv, runOptions{
		disableGlobalProviders: true,
		spanProcessor:          recorder,
	}); err != nil {
		t.Fatalf("runWithOptions(401) error = %v", err)
	}

	var sawCollectErr, sawAPIErr bool
	for _, sp := range recorder.Ended() {
		attrs := spanAttrMap(sp.Attributes())
		switch sp.Name() {
		case cloudflare.SpanCollect:
			if sp.Status().Code == codes.Error && attrs["cloudflare.failure_class"] == "auth_denied" {
				sawCollectErr = true
			}
		case cloudflare.SpanAPI:
			if sp.Status().Code == codes.Error && attrs["http.response.status_code"] == "401" {
				sawAPIErr = true
			}
		}
	}
	if !sawCollectErr || !sawAPIErr {
		t.Fatalf("expected error status on collect (%v) and api (%v) spans", sawCollectErr, sawAPIErr)
	}
}

func TestBootstrapTelemetryRejectsInvalidOTLPProtocol(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "bogus")

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--input", fixture}, strings.NewReader(""), &stdout, &stderr, nil); err == nil {
		t.Fatal("run with invalid OTEL_EXPORTER_OTLP_PROTOCOL = nil, want error")
	}
	if !strings.Contains(stderr.String(), "collector health:") {
		t.Fatalf("stderr missing collector health line: %s", stderr.String())
	}
}
