// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func stderrHealthAndResource(t *testing.T, stderr string) (map[string]any, map[string]any) {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		if payload, ok := strings.CutPrefix(line, "collector health: "); ok {
			var decoded struct {
				Health   map[string]any `json:"health"`
				Resource map[string]any `json:"resource"`
			}
			if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
				t.Fatalf("decode health JSON: %v", err)
			}
			return decoded.Health, decoded.Resource
		}
	}
	t.Fatalf("no health line in stderr: %q", stderr)
	return nil, nil
}

func stderrHealth(t *testing.T, stderr string) map[string]any {
	t.Helper()
	h, _ := stderrHealthAndResource(t, stderr)
	return h
}

type parsedMetricsEnvelope struct {
	Metrics []struct {
		Name   string `json:"name"`
		Points []struct {
			Attributes map[string]string `json:"attributes"`
			Value      *int64            `json:"value"`
			Count      *uint64           `json:"count"`
			Sum        *float64          `json:"sum"`
		} `json:"points"`
	} `json:"metrics"`
}

func stderrMetrics(t *testing.T, stderr string) parsedMetricsEnvelope {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		if payload, ok := strings.CutPrefix(line, "collector metrics: "); ok {
			var decoded parsedMetricsEnvelope
			if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
				t.Fatalf("decode metrics JSON: %v", err)
			}
			return decoded
		}
	}
	t.Fatalf("no collector metrics line in stderr: %q", stderr)
	return parsedMetricsEnvelope{}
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
	noTokMetrics := stderrMetrics(t, noTokErr.String())
	foundMissingTokMetric := false
	for _, m := range noTokMetrics.Metrics {
		if m.Name != "eshu_dp_cloudflare_claims_total" {
			continue
		}
		for _, pt := range m.Points {
			if pt.Attributes["outcome"] == "terminal" && pt.Attributes["failure_class"] == "auth_denied" && pt.Value != nil && *pt.Value == 1 {
				foundMissingTokMetric = true
			}
		}
	}
	if !foundMissingTokMetric {
		t.Fatalf("missing token path omitted terminal/auth_denied claims_total: %+v", noTokMetrics)
	}
	if !strings.Contains(noTokErr.String(), `"msg":"cloudflare claim collected"`) || !strings.Contains(noTokErr.String(), `"failure_class":"auth_denied"`) {
		t.Fatalf("missing token path omitted claim log:\n%s", noTokErr.String())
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
	t.Parallel()

	var out, errBuf bytes.Buffer
	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	if err := run([]string{"--input", fixture}, strings.NewReader(""), &out, &errBuf, nil); err != nil {
		t.Fatalf("run(--input) error = %v", err)
	}

	emitted := stderrMetrics(t, errBuf.String())
	seen := make(map[string]int, len(emitted.Metrics))
	var claimsTotal int64
	var factsTotal int64
	var durationCount uint64
	for _, m := range emitted.Metrics {
		seen[m.Name] = len(m.Points)
		for _, pt := range m.Points {
			switch m.Name {
			case "eshu_dp_cloudflare_claims_total":
				if pt.Value != nil {
					claimsTotal += *pt.Value
				}
			case "eshu_dp_cloudflare_facts_emitted_total":
				if pt.Value != nil {
					factsTotal += *pt.Value
				}
			case "eshu_dp_cloudflare_claim_duration_seconds":
				if pt.Count != nil {
					durationCount += *pt.Count
				}
			}
		}
	}
	for _, want := range []string{
		"eshu_dp_cloudflare_claims_total",
		"eshu_dp_cloudflare_facts_emitted_total",
		"eshu_dp_cloudflare_claim_duration_seconds",
	} {
		if seen[want] == 0 {
			t.Errorf("production run missing OTel metric %q in stderr collector metrics (seen: %v)", want, seen)
		}
	}
	if claimsTotal != 1 || factsTotal != 12 || durationCount != 1 {
		t.Fatalf("unexpected metric totals: claims=%d facts=%d durationCount=%d", claimsTotal, factsTotal, durationCount)
	}
	if !strings.Contains(errBuf.String(), `"msg":"cloudflare claim collected"`) {
		t.Fatalf("stderr missing per-claim structured log line:\n%s", errBuf.String())
	}

	// Failure path also flushes collector metrics and emits structured failure claim log.
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()
	failReq := sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config:          map[string]any{"account_id": "acct-live", "base_url": unauthSrv.URL},
	}
	var failIn, failOut, failErr bytes.Buffer
	if err := json.NewEncoder(&failIn).Encode(failReq); err != nil {
		t.Fatal(err)
	}
	failEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-live-test-token", true
		case redactionKeyEnv:
			return "live-redaction-key", true
		default:
			return "", false
		}
	}
	if err := run([]string{"--sdk-stdio"}, &failIn, &failOut, &failErr, failEnv); err != nil {
		t.Fatalf("run(401) error = %v", err)
	}
	failMetrics := stderrMetrics(t, failErr.String())
	foundAuthDenied := false
	for _, m := range failMetrics.Metrics {
		if m.Name != "eshu_dp_cloudflare_claims_total" {
			continue
		}
		for _, pt := range m.Points {
			if pt.Attributes["outcome"] == "terminal" && pt.Attributes["failure_class"] == "auth_denied" && pt.Value != nil && *pt.Value == 1 {
				foundAuthDenied = true
			}
		}
	}
	if !foundAuthDenied {
		t.Fatalf("failure path collector metrics missing terminal/auth_denied claim counter: %+v", failMetrics)
	}
	if !strings.Contains(failErr.String(), `"failure_class":"auth_denied"`) {
		t.Fatalf("failure path stderr missing failure_class claim log:\n%s", failErr.String())
	}
}

func TestRunClampsMaxPageBytesAtCommandBoundary(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	var out, errBuf bytes.Buffer
	if err := run([]string{"--input", fixture, "--max-page-bytes", "8388608"}, strings.NewReader(""), &out, &errBuf, nil); err != nil {
		t.Fatalf("run(--max-page-bytes 8388608) error = %v", err)
	}
	_, resource := stderrHealthAndResource(t, errBuf.String())
	got, ok := resource["max_page_bytes"].(float64)
	if !ok || int64(got) != collector.DefaultMaxPageBytes {
		t.Fatalf("CLI health resource.max_page_bytes = %v, want %d", resource["max_page_bytes"], collector.DefaultMaxPageBytes)
	}

	// Verify --sdk-stdio config.limits.maxPageBytes is also clamped in reported health.
	req := sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config: map[string]any{
			"source": map[string]any{"input": fixture},
			"limits": map[string]any{"maxPageBytes": float64(8388608)},
		},
	}
	var stdin, sOut, sErr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--sdk-stdio"}, &stdin, &sOut, &sErr, nil); err != nil {
		t.Fatalf("run(--sdk-stdio maxPageBytes=8388608) error = %v", err)
	}
	_, sResource := stderrHealthAndResource(t, sErr.String())
	sGot, ok := sResource["max_page_bytes"].(float64)
	if !ok || int64(sGot) != collector.DefaultMaxPageBytes {
		t.Fatalf("stdio health resource.max_page_bytes = %v, want %d", sResource["max_page_bytes"], collector.DefaultMaxPageBytes)
	}
}

func TestRunPagedStdioSumsMetricsToReassembledFactsAndSingleClaim(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	var continuation *collector.PageContinuation
	var reassembled []sdk.Fact
	var totalFactsMetric int64
	var totalClaimsMetric int64
	var totalRedactionsMetric int64
	var page0Stderr string
	pages := 0

	for {
		req := sdkRequest{
			ProtocolVersion: collector.ProtocolVersionV1Alpha3,
			Claim:           demoClaim(),
			Continuation:    continuation,
			Config: map[string]any{
				"source": map[string]any{"input": fixture},
				"limits": map[string]any{"maxPageBytes": float64(3500)},
			},
		}
		var stdin, stdout, stderr bytes.Buffer
		if err := json.NewEncoder(&stdin).Encode(req); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil); err != nil {
			t.Fatalf("page %d run(--sdk-stdio) error = %v\nstderr=%s", pages, err, stderr.String())
		}
		if pages == 0 {
			page0Stderr = stderr.String()
		}
		var res stdioPagedResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("page %d decode error = %v", pages, err)
		}
		if res.Page == nil {
			t.Fatalf("page %d missing page envelope", pages)
		}
		reassembled = append(reassembled, res.Facts...)
		pages++

		emitted := stderrMetrics(t, stderr.String())
		for _, m := range emitted.Metrics {
			for _, pt := range m.Points {
				if pt.Value == nil {
					continue
				}
				switch m.Name {
				case "eshu_dp_cloudflare_facts_emitted_total":
					totalFactsMetric += *pt.Value
				case "eshu_dp_cloudflare_claims_total":
					totalClaimsMetric += *pt.Value
				case "eshu_dp_cloudflare_redactions_total":
					totalRedactionsMetric += *pt.Value
				}
			}
		}
		if !res.Page.More {
			break
		}
		continuation = &collector.PageContinuation{Cursor: res.Page.Cursor}
		if pages > 10 {
			t.Fatal("exceeded expected page bound")
		}
	}

	if pages < 2 {
		t.Fatalf("expected multi-page run, got %d page(s)", pages)
	}
	if totalFactsMetric != int64(len(reassembled)) {
		t.Fatalf("summed facts_emitted_total = %d across %d pages, want exact reassembled count %d",
			totalFactsMetric, pages, len(reassembled))
	}
	if totalClaimsMetric != 1 {
		t.Fatalf("summed claims_total = %d across %d pages, want 1", totalClaimsMetric, pages)
	}
	wantLogFactCount := fmt.Sprintf(`"fact_count":%d`, len(reassembled))
	if !strings.Contains(page0Stderr, wantLogFactCount) {
		t.Fatalf("page 0 claim log missing total %s:\n%s", wantLogFactCount, page0Stderr)
	}
	if totalRedactionsMetric == 0 {
		t.Fatal("summed redactions_total = 0, want > 0 from complete.json fixture")
	}
	// Compare against single-page redactions count to prove redactions are not multiplied by page count.
	var singleOut, singleErr bytes.Buffer
	if err := run([]string{"--input", fixture}, strings.NewReader(""), &singleOut, &singleErr, nil); err != nil {
		t.Fatalf("single-page run error = %v", err)
	}
	var singleRedactions int64
	for _, m := range stderrMetrics(t, singleErr.String()).Metrics {
		if m.Name == "eshu_dp_cloudflare_redactions_total" {
			for _, pt := range m.Points {
				if pt.Value != nil {
					singleRedactions += *pt.Value
				}
			}
		}
	}
	if totalRedactionsMetric != singleRedactions {
		t.Fatalf("paged redactions_total = %d across %d pages, want single-generation count %d",
			totalRedactionsMetric, pages, singleRedactions)
	}
}
