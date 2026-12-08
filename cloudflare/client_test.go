// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func testRedactionKey(t *testing.T) redact.Key {
	t.Helper()
	key, err := redact.NewKey([]byte("cloudflare-collector-test-hmac-key"))
	if err != nil {
		t.Fatalf("NewKey() error = %v", err)
	}
	return key
}

func writeJSONResponse(t *testing.T, w http.ResponseWriter, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
}

func TestClientFullPaginatedCollectionAndRedaction(t *testing.T) {
	t.Parallel()

	const wantToken = "cf-test-bearer-value-999"
	const rawWAFExpr = `(http.host eq "secret-admin.example.com" and http.request.uri.path contains "/internal")`
	const rawOriginExpr = `(http.host eq "api.example.com")`
	const rawHeaderVal = "super-sensitive-header-secret-value"
	const rawTXTSecret = "google-site-verification=very-sensitive-txt-token"
	const rawLogpushCreds = "s3://acme-edge-logs/cf/http?region=us-east-1&access-key-id=AKIAFAKE123&secret-access-key=SECRETFAKE999"
	const rawTunnelService = "http://tunuser:tunpass@internal-api.local:8080/health?secret=abc"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected HTTP method %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "z-1", "name": "example.com", "status": "active", "paused": false, "type": "full",
					"development_mode": 0, "name_servers": []string{"ada.ns.cloudflare.com"},
					"account": map[string]any{"id": "acct-1", "name": "Acme"}, "plan": map[string]any{"name": "Enterprise"},
				}},
				"result_info": map[string]any{"page": 1, "per_page": 1, "total_pages": 1, "total_count": 1},
			})
		case "/zones/z-1/settings":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "ssl", "value": "strict"},
					{"id": "min_tls_version", "value": "1.2"},
					{"id": "always_use_https", "value": "on"},
				},
			})
		case "/zones/z-1/dns_records":
			page := r.URL.Query().Get("page")
			if page == "1" || page == "" {
				writeJSONResponse(t, w, map[string]any{
					"success": true,
					"result": []map[string]any{{
						"id": "rec-1", "name": "API.example.com.", "type": "CNAME", "proxied": true, "proxiable": true,
						"content": "alb.us-east-1.elb.amazonaws.com.", "ttl": 1,
					}},
					"result_info": map[string]any{"page": 1, "per_page": 1, "total_pages": 2, "total_count": 2},
				})
				return
			}
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "rec-2", "name": "_verify.example.com", "type": "TXT", "proxied": false, "proxiable": false,
					"content": rawTXTSecret, "ttl": 300,
				}},
				"result_info": map[string]any{"page": 2, "per_page": 1, "total_pages": 2, "total_count": 2},
			})
		case "/zones/z-1/rulesets":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rs-waf-m", "name": "Managed", "kind": "managed", "phase": "http_request_firewall_managed", "version": "1"},
					{"id": "rs-waf-c", "name": "Custom", "kind": "zone", "phase": "http_request_firewall_custom", "version": "2"},
					{"id": "rs-rl", "name": "RateLimit", "kind": "zone", "phase": "http_ratelimit", "version": "1"},
					{"id": "rs-origin", "name": "Origin", "kind": "zone", "phase": "http_request_origin", "version": "1"},
					{"id": "rs-tx", "name": "Transform", "kind": "zone", "phase": "http_request_late_transform", "version": "1"},
				},
				"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 1},
			})
		case "/zones/z-1/rulesets/rs-waf-m":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-waf-m", "name": "Managed", "kind": "managed", "phase": "http_request_firewall_managed", "version": "1",
					"rules": []map[string]any{{
						"id": "w-m-1", "action": "execute", "enabled": true, "action_parameters": map[string]any{"id": "managed-owasp"},
					}},
				},
			})
		case "/zones/z-1/rulesets/rs-waf-c":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-waf-c", "name": "Custom", "kind": "zone", "phase": "http_request_firewall_custom", "version": "2",
					"rules": []map[string]any{{
						"id": "w-c-1", "action": "block", "enabled": true, "expression": rawWAFExpr, "categories": []string{"custom"},
					}},
				},
			})
		case "/zones/z-1/rulesets/rs-rl":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-rl", "name": "RateLimit", "kind": "zone", "phase": "http_ratelimit", "version": "1",
					"rules": []map[string]any{{"id": "rl-1", "action": "block", "enabled": true, "expression": rawWAFExpr}},
				},
			})
		case "/zones/z-1/rulesets/rs-origin":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-origin", "name": "Origin", "kind": "zone", "phase": "http_request_origin",
					"rules": []map[string]any{{
						"id": "or-1", "action": "route", "enabled": true, "expression": rawOriginExpr,
						"action_parameters": map[string]any{"origin": map[string]any{"host": "origin.internal.net", "port": 8443}},
					}},
				},
			})
		case "/zones/z-1/rulesets/rs-tx":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-tx", "name": "Transform", "kind": "zone", "phase": "http_request_late_transform",
					"rules": []map[string]any{{
						"id": "tx-1", "action": "rewrite", "enabled": true, "expression": rawOriginExpr,
						"action_parameters": map[string]any{"headers": map[string]any{
							"X-Edge-Auth": map[string]any{"operation": "set", "value": rawHeaderVal},
							"X-Region":    map[string]any{"operation": "set", "value": "us"},
						}},
					}},
				},
			})
		case "/zones/z-1/pagerules":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "pr-1", "status": "active", "priority": 1,
					"targets": []map[string]any{{"target": "url", "constraint": map[string]any{"operator": "matches", "value": "https://old.example.com/path?token=leaked"}}},
					"actions": []map[string]any{{"id": "forwarding_url"}},
				}},
			})
		case "/zones/z-1/logpush/jobs":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": 9001, "dataset": "http_requests", "enabled": true, "destination_conf": rawLogpushCreds, "frequency": "high", "kind": "edge",
				}},
			})
		case "/accounts/acct-1/cfd_tunnel":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-1", "name": "prod-tun", "status": "healthy", "tun_type": "cfd_tunnel", "remote_config": true,
					"connections": []map[string]any{{"client_version": "2026.2.0"}},
				}},
			})
		case "/accounts/acct-1/cfd_tunnel/tun-1/configurations":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{"config": map[string]any{
					"ingress": []map[string]any{{"hostname": "internal.example.com", "service": rawTunnelService}},
				}},
			})
		case "/accounts/acct-1/access/apps":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "app-1", "name": "Admin", "type": "self_hosted", "domain": "admin.example.com",
					"allowed_idps": []string{"idp-1"}, "policies": []map[string]any{{"decision": "non_identity"}},
				}},
			})
		case "/accounts/acct-1/logpush/jobs":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "9002", "dataset": "audit_logs", "enabled": true,
					"destination_conf": "https://user:secretpass@logs.example.com/ingest?api_key=abc",
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: wantToken, PerPage: 1})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	snap, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount() error = %v", err)
	}
	if snap.Partial || len(snap.Warnings) != 0 {
		t.Fatalf("unexpected partial/warnings: partial=%v warnings=%+v", snap.Partial, snap.Warnings)
	}
	if len(snap.Zones) != 1 || len(snap.DNSRecords) != 2 || len(snap.WAFRulesets) != 3 ||
		len(snap.EdgeRules) != 3 || len(snap.Tunnels) != 1 || len(snap.AccessApps) != 1 || len(snap.LogpushJobs) != 2 {
		t.Fatalf("unexpected counts: zones=%d dns=%d waf=%d edge=%d tun=%d app=%d lp=%d",
			len(snap.Zones), len(snap.DNSRecords), len(snap.WAFRulesets), len(snap.EdgeRules), len(snap.Tunnels), len(snap.AccessApps), len(snap.LogpushJobs))
	}
	if snap.Tunnels[0].OriginServices[0] != "http://internal-api.local:8080" {
		t.Fatalf("OriginServices = %v, want sanitized http://internal-api.local:8080", snap.Tunnels[0].OriginServices)
	}

	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(rawSnap)
	for _, forbidden := range []string{wantToken, rawWAFExpr, rawOriginExpr, rawHeaderVal, rawTXTSecret, "AKIAFAKE123", "SECRETFAKE999", "tunpass", "secretpass", "api_key=abc"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("serialized snapshot leaked sensitive string %q", forbidden)
		}
	}
}

func TestClientDegrades403And404ToWarningsAndClassifiesAuthAnd429(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-1"}}},
			})
		case "/zones/z-1/settings":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "ssl", "value": "strict"},
					{"id": "min_tls_version", "value": "1.2"},
					{"id": "always_use_https", "value": true},
				},
			})
		case "/zones/z-1/dns_records", "/zones/z-1/rulesets", "/zones/z-1/pagerules":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		case "/zones/z-1/logpush/jobs", "/accounts/acct-1/access/apps":
			w.WriteHeader(http.StatusForbidden)
		case "/accounts/acct-1/cfd_tunnel", "/accounts/acct-1/logpush/jobs":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount(403/404) error = %v, want partial success", err)
	}
	if !snap.Partial || len(snap.Warnings) < 4 {
		t.Fatalf("partial=%v warnings=%d, want partial=true with >=4 warnings", snap.Partial, len(snap.Warnings))
	}

	// 401 classifies as FailureAuthDenied.
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()
	authClient, _ := NewClient(ClientConfig{BaseURL: authSrv.URL, Token: "bad-tok"})
	_, err = authClient.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: testRedactionKey(t)})
	failure := classifyProviderError(err)
	if failure.FailureClass() != string(transport.FailureAuthDenied) || !failure.TerminalFailure() {
		t.Fatalf("401 failure = (%s, terminal=%v), want auth_denied/terminal", failure.FailureClass(), failure.TerminalFailure())
	}

	// 429 classifies as FailureRateLimited (retryable) with Retry-After preserved.
	rlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer rlSrv.Close()
	rlClient, _ := NewClient(ClientConfig{BaseURL: rlSrv.URL, Token: "tok-1"})
	_, err = rlClient.CollectAccount(context.Background(), CollectAccountRequest{AccountID: "acct-1", RedactionKey: testRedactionKey(t)})
	rlFailure := classifyProviderError(err)
	if rlFailure.FailureClass() != string(transport.FailureRateLimited) || rlFailure.TerminalFailure() {
		t.Fatalf("429 failure = (%s, terminal=%v), want rate_limited/retryable", rlFailure.FailureClass(), rlFailure.TerminalFailure())
	}
	if rlFailure.RetryAfterDelay().Seconds() != 45 {
		t.Fatalf("RetryAfterDelay = %v, want 45s", rlFailure.RetryAfterDelay())
	}

	var httpErr transport.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTPError 429, got %v", err)
	}
}

func TestClientTruncationAndValidationErrors(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "z-1", "name": "one.example.com", "status": "active", "account": map[string]any{"id": "acct-1"}},
					{"id": "z-2", "name": "two.example.com", "status": "active", "account": map[string]any{"id": "acct-1"}},
				},
				"result_info": map[string]any{"page": 1, "per_page": 2, "total_pages": 5, "total_count": 10},
			})
		case "/zones/z-1/settings":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []map[string]any{{"id": "ssl", "value": "strict"}}})
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", MaxPages: 1, MaxRecords: 1})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount(truncated) error = %v", err)
	}
	if !snap.Partial || len(snap.Warnings) == 0 || snap.Warnings[0].WarningKind != "truncated" {
		t.Fatalf("expected truncated warning, got partial=%v warnings=%+v", snap.Partial, snap.Warnings)
	}
	if _, err := NewClient(ClientConfig{Token: ""}); err == nil {
		t.Fatal("NewClient(empty token) = nil, want error")
	}
	if _, err := NewClient(ClientConfig{BaseURL: "https://user:pass@api.cloudflare.com", Token: "x"}); err == nil {
		t.Fatal("NewClient(credentialed URL) = nil, want error")
	}
}

func TestClientEscapesPathIdentifiers(t *testing.T) {
	t.Parallel()

	var seenPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "z/1", "name": "example.com", "status": "active",
					"account": map[string]any{"id": "acct/1"},
				}},
			})
		case "/zones/z%2F1/rulesets":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "rs/1", "name": "Custom", "kind": "zone", "phase": "http_request_firewall_custom",
				}},
			})
		case "/accounts/acct%2F1/cfd_tunnel":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun/1", "name": "t", "status": "healthy",
				}},
			})
		default:
			if strings.Contains(r.URL.Path, "/settings/") || strings.HasSuffix(r.URL.Path, "/configurations") || strings.Contains(r.URL.Path, "/rulesets/") {
				writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{}})
				return
			}
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct/1",
		RedactionKey: testRedactionKey(t),
	}); err != nil {
		t.Fatalf("CollectAccount() error = %v", err)
	}

	wantSubstrings := []string{
		"/zones/z%2F1/settings",
		"/zones/z%2F1/dns_records",
		"/zones/z%2F1/rulesets/rs%2F1",
		"/accounts/acct%2F1/cfd_tunnel/tun%2F1/configurations",
		"/accounts/acct%2F1/access/apps",
		"/accounts/acct%2F1/logpush/jobs",
	}
	joined := strings.Join(seenPaths, "\n")
	for _, want := range wantSubstrings {
		if !strings.Contains(joined, want) {
			t.Errorf("expected escaped request path %q; seen:\n%s", want, joined)
		}
	}

	if got := clampInt32(math.MaxInt32 + 10); got != math.MaxInt32 {
		t.Fatalf("clampInt32(overflow) = %d, want %d", got, math.MaxInt32)
	}
	if got := clampInt32(math.MinInt32 - 10); got != math.MinInt32 {
		t.Fatalf("clampInt32(underflow) = %d, want %d", got, math.MinInt32)
	}
}

func TestClientEnforcesPerPageCapAndBatchZoneSettings(t *testing.T) {
	t.Parallel()

	var batchSettingsCalls int
	var singleSettingCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if raw := r.URL.Query().Get("per_page"); raw != "" {
			if raw != "50" && raw != "25" && raw != "10" && raw != "1" {
				w.WriteHeader(http.StatusBadRequest)
				writeJSONResponse(t, w, map[string]any{
					"success": false,
					"errors":  []map[string]any{{"message": "query parameter error: per_page cannot be greater than 50"}},
				})
				return
			}
		}
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-1"}}},
			})
		case "/zones/z-1/settings":
			batchSettingsCalls++
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "ssl", "value": "full"},
					{"id": "min_tls_version", "value": "1.2"},
					{"id": "always_use_https", "value": "on"},
					{"id": "0rtt", "value": "off"},
				},
			})
		case "/zones/z-1/settings/ssl", "/zones/z-1/settings/min_tls_version", "/zones/z-1/settings/always_use_https":
			singleSettingCalls++
			w.WriteHeader(http.StatusNotFound)
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount() error = %v, want success with per_page<=50", err)
	}
	if batchSettingsCalls != 1 || singleSettingCalls != 0 {
		t.Fatalf("settings calls: batch=%d single=%d, want batch=1 single=0", batchSettingsCalls, singleSettingCalls)
	}
	if len(snap.Zones) != 1 {
		t.Fatalf("zones = %d, want 1", len(snap.Zones))
	}
	z := snap.Zones[0]
	if z.TLSMode == nil || *z.TLSMode != "full" || z.MinTLSVersion == nil || *z.MinTLSVersion != "1.2" || z.AlwaysUseHTTPS == nil || !*z.AlwaysUseHTTPS {
		t.Fatalf("zone settings = (tls=%v, min=%v, https=%v), want (full, 1.2, true)", z.TLSMode, z.MinTLSVersion, z.AlwaysUseHTTPS)
	}
}
