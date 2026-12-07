// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func stderrHealth(t *testing.T, stderr string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		if payload, ok := strings.CutPrefix(line, "collector health: "); ok {
			var decoded struct {
				Health map[string]any `json:"health"`
			}
			if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
				t.Fatalf("decode health JSON: %v", err)
			}
			return decoded.Health
		}
	}
	t.Fatalf("no health line in stderr: %q", stderr)
	return nil
}

func TestFileModeAndUnchangedAndBudgetFailures(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json"}, strings.NewReader(""), &stdout, &stderr, nil); err != nil {
		t.Fatalf("run(complete) error = %v", err)
	}
	var res sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode stdout: %v", err)
	}
	if res.State != sdk.ResultComplete || len(res.Facts) != 12 {
		t.Fatalf("state=%s facts=%d, want complete/12", res.State, len(res.Facts))
	}
	h := stderrHealth(t, stderr.String())
	digest, ok := h["last_digest"].(string)
	if !ok || !strings.HasPrefix(digest, "cloudflare:") {
		t.Fatalf("health last_digest = %v", h["last_digest"])
	}

	// Re-run with --previous-digest -> ResultUnchanged.
	var uOut, uErr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json", "--previous-digest", digest}, strings.NewReader(""), &uOut, &uErr, nil); err != nil {
		t.Fatalf("run(unchanged) error = %v", err)
	}
	var uRes sdk.Result
	if err := json.Unmarshal(uOut.Bytes(), &uRes); err != nil {
		t.Fatal(err)
	}
	if uRes.State != sdk.ResultUnchanged || len(uRes.Facts) != 0 {
		t.Fatalf("unchanged = (%s, %d)", uRes.State, len(uRes.Facts))
	}
	uHealth := stderrHealth(t, uErr.String())
	if uHealth["last_success_at"] != "0001-01-01T00:00:00Z" {
		t.Fatalf("unchanged moved last_success_at: %v", uHealth)
	}

	// Budget failure -> ResultTerminal observed in stderr health.
	var bOut, bErr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json", "--max-records", "1"}, strings.NewReader(""), &bOut, &bErr, nil); err != nil {
		t.Fatalf("run(max-records=1) error = %v", err)
	}
	bHealth := stderrHealth(t, bErr.String())
	if bHealth["last_error"] != "fact-budget-exceeded" {
		t.Fatalf("health last_error = %v, want fact-budget-exceeded", bHealth["last_error"])
	}

	// Negative limits fail closed.
	for _, flag := range []string{"--max-records", "--max-payload-bytes", "--claim-timeout-seconds", "--max-page-bytes"} {
		var sOut, sErr bytes.Buffer
		if err := run([]string{flag, "-1"}, strings.NewReader(""), &sOut, &sErr, nil); err == nil {
			t.Errorf("run(%s -1) = nil, want failure", flag)
		}
	}
}

func TestStdioLiveModeAuthPartialRateLimitAndSecretGuards(t *testing.T) {
	t.Parallel()

	const liveToken = "cf-live-test-token-value"
	const liveRedactionKey = "live-hmac-key-material"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-live"}}},
			})
		case "/zones/z-1/settings/ssl", "/zones/z-1/settings/min_tls_version", "/zones/z-1/settings/always_use_https":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "s", "value": "strict"}})
		case "/zones/z-1/dns_records", "/zones/z-1/rulesets", "/zones/z-1/pagerules", "/zones/z-1/logpush/jobs",
			"/accounts/acct-live/cfd_tunnel", "/accounts/acct-live/logpush/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case "/accounts/acct-live/access/apps":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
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
	req := sdkRequest{
		ProtocolVersion: "collector-sdk/v1alpha3",
		Claim:           demoClaim(),
		Config: map[string]any{
			"account_id":    "acct-live",
			"base_url":      srv.URL,
			"api_token_env": cloudflareAuthEnv,
			"source":        map[string]any{"redactionKeyEnv": redactionKeyEnv},
		},
	}
	var stdin bytes.Buffer
	_ = json.NewEncoder(&stdin).Encode(req)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, liveEnv); err != nil {
		t.Fatalf("live stdio error = %v\nstderr=%s", err, stderr.String())
	}
	if strings.Contains(stdout.String(), liveToken) || strings.Contains(stderr.String(), liveToken) ||
		strings.Contains(stdout.String(), liveRedactionKey) || strings.Contains(stderr.String(), liveRedactionKey) {
		t.Fatal("live stdio leaked token or redaction key")
	}
	var res stdioPagedResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("live state = %s, want partial (403 access/apps)", res.State)
	}

	// Missing CLOUDFLARE_API_TOKEN returns ResultTerminal auth_denied.
	var noTokIn, noTokOut, noTokErr bytes.Buffer
	_ = json.NewEncoder(&noTokIn).Encode(req)
	if err := run([]string{"--sdk-stdio"}, &noTokIn, &noTokOut, &noTokErr, func(string) (string, bool) { return "", false }); err != nil {
		t.Fatalf("missing token error = %v", err)
	}
	var authRes sdk.Result
	_ = json.Unmarshal(noTokOut.Bytes(), &authRes)
	if authRes.State != sdk.ResultTerminal || authRes.Statuses[0].FailureClass != "auth_denied" {
		t.Fatalf("missing token result = %+v", authRes)
	}

	// Embedded credentials in Config fail closed.
	badCfgReq := req
	badCfgReq.Config = map[string]any{"account_id": "acct-live", "api_token": "never-allowed"}
	var badIn, badOut, badErr bytes.Buffer
	_ = json.NewEncoder(&badIn).Encode(badCfgReq)
	if err := run([]string{"--sdk-stdio"}, &badIn, &badOut, &badErr, liveEnv); err == nil {
		t.Fatal("embedded config api_token succeeded, want error")
	}

	// HTTP 429 in live mode maps to ResultRetryable.
	rlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "12")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer rlSrv.Close()
	rlReq := req
	rlReq.Config = map[string]any{"account_id": "acct-live", "base_url": rlSrv.URL}
	var rlIn, rlOut, rlErr bytes.Buffer
	_ = json.NewEncoder(&rlIn).Encode(rlReq)
	if err := run([]string{"--sdk-stdio"}, &rlIn, &rlOut, &rlErr, liveEnv); err != nil {
		t.Fatalf("429 stdio error = %v", err)
	}
	var rlRes sdk.Result
	_ = json.Unmarshal(rlOut.Bytes(), &rlRes)
	if rlRes.State != sdk.ResultRetryable || rlRes.Statuses[0].RetryAfterSeconds != 12 {
		t.Fatalf("429 stdio result = %+v", rlRes)
	}
}

func TestRunEmitsOTELMetricsAndClaimLog(t *testing.T) {
	prev := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	var out, errBuf bytes.Buffer
	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	if err := run([]string{"--input", fixture}, strings.NewReader(""), &out, &errBuf, nil); err != nil {
		t.Fatalf("run(--input) error = %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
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
		"eshu_dp_cloudflare_claim_duration_seconds",
	} {
		if !seen[want] {
			t.Errorf("production run missing OTel metric %q (collected: %v)", want, seen)
		}
	}
	if !strings.Contains(errBuf.String(), `"msg":"cloudflare claim collected"`) {
		t.Fatalf("stderr missing per-claim structured log line:\n%s", errBuf.String())
	}
}
