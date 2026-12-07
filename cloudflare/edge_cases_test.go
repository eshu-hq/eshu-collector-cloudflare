// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func TestClientValidationAndAPIErrors(t *testing.T) {
	t.Parallel()

	if _, err := NewClient(ClientConfig{BaseURL: "://bad-url", Token: "tok"}); err == nil {
		t.Fatal("NewClient(bad URL) = nil, want error")
	}
	if _, err := NewClient(ClientConfig{BaseURL: "https://api.cloudflare.com/client/v4", Token: "  "}); err == nil {
		t.Fatal("NewClient(blank token) = nil, want error")
	}

	key := testRedactionKey(t)
	c, err := NewClient(ClientConfig{BaseURL: "https://api.cloudflare.com/client/v4", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CollectAccount(context.Background(), CollectAccountRequest{RedactionKey: key}); err == nil {
		t.Fatal("CollectAccount(empty AccountID) = nil, want error")
	}
	if _, err := c.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1"}); err == nil {
		t.Fatal("CollectAccount(zero RedactionKey) = nil, want error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/success-false":
			writeJSONResponse(t, w, map[string]any{"success": false, "errors": []map[string]any{{"code": 9109}}})
		case "/bad-list":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{"not": "a list"}})
		case "/bad-obj":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []string{"not", "an", "object"}})
		case "/null-obj":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": nil})
		default:
			_, _ = w.Write([]byte("{not-json"))
		}
	}))
	defer srv.Close()

	errClient, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	snap := &AccountSnapshot{}
	if _, _, err := getPaginatedList[apiZone](errClient, context.Background(), "op", "/success-false", nil, "acct-1", nil, snap); err == nil || errors.Unwrap(err) == nil || !strings.Contains(errors.Unwrap(err).Error(), "9109") {
		t.Fatalf("success=false err = %v (cause=%v), want code=9109", err, errors.Unwrap(err))
	}
	if _, _, err := getPaginatedList[apiZone](errClient, context.Background(), "op", "/bad-list", nil, "acct-1", nil, snap); err == nil {
		t.Fatal("bad-list = nil, want error")
	}
	var obj apiZoneSetting
	if err := errClient.getObject(context.Background(), "op", "/bad-obj", &obj); err == nil {
		t.Fatal("bad-obj = nil, want error")
	}
	if err := errClient.getObject(context.Background(), "op", "/null-obj", &obj); err != nil {
		t.Fatalf("null-obj = %v, want nil", err)
	}
	if _, err := errClient.doGet(context.Background(), "op", "/broken", nil); err == nil {
		t.Fatal("invalid json = nil, want error")
	}
	degraded := &endpointDegradedError{status: 403, endpoint: "/zones", outcome: "permission_hidden"}
	if !strings.Contains(degraded.Error(), "403") {
		t.Fatalf("endpointDegradedError.Error() = %q", degraded.Error())
	}
}

func TestClientCursorFilterOverflowAndDegradations(t *testing.T) {
	t.Parallel()

	key := testRedactionKey(t)
	var gotCursor string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			cur := r.URL.Query().Get("cursor")
			if cur == "" {
				writeJSONResponse(t, w, map[string]any{
					"success": true,
					"result": []map[string]any{
						{"id": "z-keep", "name": "keep.example.com.", "status": "active", "development_mode": 1},
					},
					"result_info": map[string]any{"cursors": map[string]any{"after": "cur-2"}},
				})
				return
			}
			gotCursor = cur
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "z-skip", "name": "skip.example.com", "status": "active"},
				},
			})
		case "/zones/z-keep/settings/ssl", "/zones/z-keep/settings/min_tls_version", "/zones/z-keep/settings/always_use_https":
			w.WriteHeader(http.StatusForbidden)
		case "/zones/z-keep/dns_records":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "d1", "name": "a.keep.example.com", "type": "A", "content": "198.51.100.1", "ttl": 60, "comment": "token=do-not-emit"},
					{"id": "d2", "name": "b.keep.example.com", "type": "A", "content": "198.51.100.2", "ttl": 60},
					{"id": "d3", "name": "c.keep.example.com", "type": "A", "content": "198.51.100.3", "ttl": 60},
				},
			})
		case "/zones/z-keep/rulesets":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rs-cache", "name": "cache", "kind": "zone", "phase": "http_request_cache_settings"},
					{"id": "rs-denied", "name": "waf", "kind": "zone", "phase": "http_request_firewall_custom"},
				},
			})
		case "/zones/z-keep/rulesets/rs-denied":
			w.WriteHeader(http.StatusForbidden)
		case "/zones/z-keep/pagerules", "/zones/z-keep/logpush/jobs", "/accounts/acct-1/access/apps", "/accounts/acct-1/logpush/jobs":
			w.WriteHeader(http.StatusNotFound)
		case "/accounts/acct-1/cfd_tunnel":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "t-local", "name": "local", "status": "healthy", "remote_config": false},
					{"id": "t-remote", "name": "remote", "status": "healthy", "remote_config": true},
				},
			})
		case "/accounts/acct-1/cfd_tunnel/t-remote/configurations":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok", MaxRecords: 2, PerPage: 10})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := c.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		AccountName:  "Acme",
		ZoneIDs:      []string{"z-keep"},
		RedactionKey: key,
	})
	if err != nil {
		t.Fatalf("CollectAccount() error = %v", err)
	}
	if gotCursor != "cur-2" {
		t.Fatalf("cursor query = %q, want cur-2", gotCursor)
	}
	if !snap.Partial || len(snap.Zones) != 1 || len(snap.DNSRecords) != 2 || len(snap.Tunnels) != 2 || len(snap.Warnings) < 6 {
		t.Fatalf("unexpected snapshot counts: partial=%v zones=%d dns=%d tunnels=%d warnings=%d",
			snap.Partial, len(snap.Zones), len(snap.DNSRecords), len(snap.Tunnels), len(snap.Warnings))
	}
	if snap.DNSRecords[0].Comment != nil {
		t.Fatalf("secret-like comment was not stripped: %+v", *snap.DNSRecords[0].Comment)
	}
	// Trigger top-level 403 on /zones without failing the whole claim.
	zonesDeniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
	}))
	defer zonesDeniedSrv.Close()
	c2, _ := NewClient(ClientConfig{BaseURL: zonesDeniedSrv.URL, Token: "tok"})
	snap2, err := c2.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: key})
	if err != nil || !snap2.Partial || len(snap2.Warnings) == 0 {
		t.Fatalf("zones 403 degradation failed: err=%v partial=%v warnings=%d", err, snap2.Partial, len(snap2.Warnings))
	}
}

func TestClientDecodeHelpers(t *testing.T) {
	t.Parallel()

	if got := decodeAPIID(json.RawMessage(`null`)); got != "" {
		t.Fatalf("decodeAPIID(null) = %q", got)
	}
	if got := decodeAPIID(json.RawMessage(`"id-1"`)); got != "id-1" {
		t.Fatalf("decodeAPIID(str) = %q", got)
	}
	if got := decodeSettingString(json.RawMessage(`123`)); got != "" {
		t.Fatalf("decodeSettingString(123) = %q", got)
	}
	if b := decodeSettingBool(json.RawMessage(`"off"`)); b == nil || *b {
		t.Fatalf("decodeSettingBool(off) = %v", b)
	}
	if b := decodeSettingBool(json.RawMessage(`false`)); b == nil || *b {
		t.Fatalf("decodeSettingBool(false) = %v", b)
	}
	if b := decodeSettingBool(json.RawMessage(`123`)); b != nil {
		t.Fatalf("decodeSettingBool(123) = %v, want nil", b)
	}
	if got := extractPatternHostname("app.example.com:8443/v1?x=1"); got != "app.example.com" {
		t.Fatalf("extractPatternHostname(host:port) = %q", got)
	}
	if got := extractPatternHostname("/relative-only"); got != "" {
		t.Fatalf("extractPatternHostname(/relative-only) = %q", got)
	}
}

func TestFixtureProviderAndGenerationErrors(t *testing.T) {
	t.Parallel()

	if _, err := LoadFixtureProvider(nil); err == nil {
		t.Fatal("LoadFixtureProvider(nil) = nil, want error")
	}
	if _, err := LoadFixtureProvider(strings.NewReader("{bad")); err == nil {
		t.Fatal("LoadFixtureProvider(bad json) = nil, want error")
	}
	if _, err := LoadFixtureProvider(strings.NewReader(`{"zones":[]}`)); err == nil {
		t.Fatal("LoadFixtureProvider(missing account_id) = nil, want error")
	}

	key := testRedactionKey(t)
	raw := `{"account_id":"acct-f","observed_at":"2026-12-07T00:00:00Z","zones":[{"id":"z1","name":"a.example","status":"active"},{"id":"z2","name":"b.example","status":"active"}],"logpush_jobs":[{"id":"lp-acct","dataset":"audit_logs","enabled":true,"destination_conf":"r2://audit/cf"}],"warnings":[{"warning_kind":"truncated","outcome":"truncated"}]}`
	fp, err := LoadFixtureProvider(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if fp.AccountID() != "acct-f" {
		t.Fatalf("AccountID() = %q", fp.AccountID())
	}
	if _, err := fp.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-f"}); err == nil {
		t.Fatal("expected zero key error")
	}
	if _, err := fp.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-other", RedactionKey: key}); err == nil {
		t.Fatal("expected account mismatch error")
	}
	snap, err := fp.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-f", ZoneIDs: []string{"z1"}, RedactionKey: key})
	if err != nil || len(snap.Zones) != 1 || len(snap.LogpushJobs) != 1 || len(snap.Warnings) != 1 || !snap.Partial {
		t.Fatalf("filtered fixture snapshot unexpected: %+v, err=%v", snap, err)
	}

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	validBoundary := Boundary{CollectorInstanceID: "i", ScopeID: "s", GenerationID: "g", SourceSystem: SourceSystem, SourceURI: "https://api.cloudflare.com", ObservedAt: now}
	for _, mut := range []func(*Boundary){
		func(b *Boundary) { b.CollectorInstanceID = "" },
		func(b *Boundary) { b.ScopeID = "" },
		func(b *Boundary) { b.GenerationID = "" },
		func(b *Boundary) { b.SourceSystem = "other" },
		func(b *Boundary) { b.SourceURI = "" },
		func(b *Boundary) { b.ObservedAt = time.Time{} },
	} {
		b := validBoundary
		mut(&b)
		if _, err := NewGeneration(b); err == nil {
			t.Fatalf("NewGeneration(%+v) = nil, want error", b)
		}
	}

	for _, snapCase := range []AccountSnapshot{
		{Zones: []ZoneObservation{{AccountID: "a"}}},
		{DNSRecords: []DNSRecordObservation{{AccountID: "a", ZoneID: "z"}}},
		{WAFRulesets: []WAFRulesetObservation{{AccountID: "a"}}},
		{EdgeRules: []EdgeRuleObservation{{AccountID: "a", ZoneID: "z"}}},
		{Tunnels: []TunnelObservation{{AccountID: "a"}}},
		{AccessApps: []AccessAppObservation{{AccountID: "a"}}},
		{LogpushJobs: []LogpushJobObservation{{AccountID: "a"}}},
		{Warnings: []WarningObservation{{AccountID: "a"}}},
	} {
		gen, err := NewGeneration(validBoundary)
		if err != nil {
			t.Fatal(err)
		}
		if err := gen.AddAccountSnapshot(snapCase); err == nil {
			t.Fatalf("AddAccountSnapshot(%+v) = nil, want error", snapCase)
		}
	}
}

func TestSourceValidationBudgetsErrorsAndTelemetry(t *testing.T) {
	t.Parallel()

	key := testRedactionKey(t)
	fp, err := LoadFixtureProvider(strings.NewReader(`{"account_id":"acct-example-001","zones":[{"id":"z1","name":"example.com","status":"active"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []SourceConfig{
		{AccountID: "a", Provider: fp, RedactionKey: key},
		{CollectorInstanceID: "i", Provider: fp, RedactionKey: key},
		{CollectorInstanceID: "i", AccountID: "a", RedactionKey: key},
		{CollectorInstanceID: "i", AccountID: "a", Provider: fp},
	} {
		if _, err := NewClaimedSource(cfg); err == nil {
			t.Fatalf("NewClaimedSource(%+v) = nil, want error", cfg)
		}
	}

	otelMetrics, err := NewOTELMetrics(nil)
	if err != nil {
		t.Fatal(err)
	}
	discard := DiscardMetrics()
	discard.RecordClaim(context.Background(), "ok", "", time.Millisecond)
	discard.RecordFactsEmitted(context.Background(), "cloudflare_zone", 1)
	discard.RecordWarning(context.Background(), "truncated", "truncated")
	discard.RecordRedaction(context.Background(), 1)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            fp,
		RedactionKey:        key,
		Metrics:             otelMetrics,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	validGrant := validSourceGrant(now)
	baseClaim := testClaim("gen-1")
	for _, mut := range []func(*sdk.Claim){
		func(c *sdk.Claim) { c.InstanceID = "wrong" },
		func(c *sdk.Claim) { c.CollectorKind = "aws" },
		func(c *sdk.Claim) { c.SourceSystem = "aws" },
		func(c *sdk.Claim) { c.GenerationID = "" },
	} {
		c := baseClaim
		mut(&c)
		if _, _, err := src.Collect(context.Background(), c, validGrant); err == nil {
			t.Fatalf("Collect(invalid claim %+v) = nil, want error", c)
		}
	}

	// MaxPayloadBytes exceeded triggers terminal payload-budget-exceeded.
	tinyPayloadSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            fp,
		RedactionKey:        key,
		Limits:              collector.ResourceUse{MaxRecordsPerClaim: 100, MaxPayloadBytes: 10, ClaimTimeoutSeconds: 30, MaxPageBytes: 4096},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := tinyPayloadSrc.Collect(context.Background(), baseClaim, validGrant)
	if err != nil || res.State != sdk.ResultTerminal || res.Statuses[0].FailureClass != FailureClassPayloadBudgetExceeded {
		t.Fatalf("tinyPayload = (%+v, %v), want %s", res, err, FailureClassPayloadBudgetExceeded)
	}

	// ResultFromError covers nil, plain error, ErrStaleGeneration, and 503 retryable.
	if _, ok := ResultFromError(baseClaim, time.Time{}, nil); ok {
		t.Fatal("ResultFromError(nil) = true")
	}
	if _, ok := ResultFromError(baseClaim, now, errors.New("plain")); ok {
		t.Fatal("ResultFromError(plain) = true")
	}
	if staleRes, ok := ResultFromError(baseClaim, now, ErrStaleGeneration); !ok || staleRes.State != sdk.ResultTerminal {
		t.Fatalf("ResultFromError(stale) = (%+v, %v)", staleRes, ok)
	}
	retry503 := transport.NewProviderFailure("cloudflare", transport.FailureRetryable, false, transport.HTTPError{Provider: "cloudflare", StatusCode: http.StatusServiceUnavailable})
	if retryRes, ok := ResultFromError(baseClaim, now, retry503); !ok || retryRes.State != sdk.ResultRetryable || retryRes.Statuses[0].RetryAfterSeconds != defaultRetryableSeconds {
		t.Fatalf("ResultFromError(503) = (%+v, %v)", retryRes, ok)
	}
	if got := clampLatencyMS(-5 * time.Millisecond); got != 0 {
		t.Fatalf("clampLatencyMS(neg) = %d, want 0", got)
	}
	if got := src.elapsedSince(now.Add(time.Minute)); got != 0 {
		t.Fatalf("elapsedSince(future) = %v, want 0", got)
	}
	otelMetrics.RecordClaim(context.Background(), "terminal", "auth_denied", time.Millisecond)
	otelMetrics.RecordFactsEmitted(context.Background(), "cloudflare_zone", 0)
	otelMetrics.RecordWarning(context.Background(), "truncated", "truncated")
	otelMetrics.RecordRedaction(context.Background(), 0)
}

func TestClientMaxPagesAndUpstream500Propagation(t *testing.T) {
	t.Parallel()

	key := testRedactionKey(t)
	// MaxPages truncation + remaining <= 0 truncation.
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success":     true,
				"result":      []map[string]any{{"id": "z1", "name": "a.example", "status": "active"}},
				"result_info": map[string]any{"total_pages": 3, "total_count": 5},
			})
		case strings.HasPrefix(r.URL.Path, "/zones/z1/settings/"):
			writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{"id": "s", "value": "strict"}})
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer pageSrv.Close()
	cMaxPages, _ := NewClient(ClientConfig{BaseURL: pageSrv.URL, Token: "tok", MaxPages: 1, PerPage: 1})
	snap, err := cMaxPages.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: key})
	if err != nil || !snap.Partial || len(snap.Warnings) == 0 || snap.Warnings[0].HiddenCount == nil || *snap.Warnings[0].HiddenCount != 4 {
		t.Fatalf("maxPages snap = %+v, err=%v", snap, err)
	}

	cZeroRem, _ := NewClient(ClientConfig{BaseURL: pageSrv.URL, Token: "tok", MaxRecords: 1, PerPage: 1})
	pageSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" && r.URL.Query().Get("page") == "1" {
			writeJSONResponse(t, w, map[string]any{
				"success":     true,
				"result":      []map[string]any{{"id": "z1", "name": "a.example", "status": "active"}},
				"result_info": map[string]any{"total_pages": 2},
			})
			return
		}
		if r.URL.Path == "/zones" && r.URL.Query().Get("page") == "2" {
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z2", "name": "b.example", "status": "active"}},
			})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/zones/") && strings.Contains(r.URL.Path, "/settings/") {
			writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{"id": "s", "value": "strict"}})
			return
		}
		writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
	}))
	defer pageSrv2.Close()
	cZeroRem.baseURL, _ = transport.ParseBaseURL("cloudflare", pageSrv2.URL)
	snapRem, err := cZeroRem.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: key})
	if err != nil || !snapRem.Partial || len(snapRem.Zones) != 1 {
		t.Fatalf("remaining<=0 snap = %+v, err=%v", snapRem, err)
	}

	// Non-degraded HTTP 500 propagates out of every collection stage.
	failPaths := []string{
		"/zones/z1/dns_records",
		"/zones/z1/rulesets",
		"/zones/z1/pagerules",
		"/zones/z1/logpush/jobs",
		"/accounts/acct-1/cfd_tunnel",
		"/accounts/acct-1/access/apps",
		"/accounts/acct-1/logpush/jobs",
	}
	for _, failPath := range failPaths {
		srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == failPath {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if r.URL.Path == "/zones" {
				writeJSONResponse(t, w, map[string]any{"success": true, "result": []map[string]any{{"id": "z1", "name": "a.example", "status": "active"}}})
				return
			}
			if strings.HasPrefix(r.URL.Path, "/zones/z1/settings/") {
				writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{"id": "s", "value": "strict"}})
				return
			}
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}))
		c500, _ := NewClient(ClientConfig{BaseURL: srv500.URL, Token: "tok"})
		_, err := c500.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: key})
		srv500.Close()
		if err == nil {
			t.Errorf("path %s HTTP 500 returned nil, want error", failPath)
		}
	}
}
