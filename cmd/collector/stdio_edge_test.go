// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func TestParseSDKStdioValidationAndDerivation(t *testing.T) {
	t.Parallel()

	// Derive account_id from claim.Scope.ID when config.account_id omitted,
	// plus normalize claim defaults and parse zone_ids / limits.
	rawValid, _ := json.Marshal(map[string]any{
		"protocol_version": "collector-sdk/v1alpha3",
		"claim": map[string]any{
			"scope":         map[string]any{"id": "cloudflare:account:acct-scope-9", "kind": "cloudflare_account"},
			"source_run_id": "run-1",
			"work_item_id":  "work-1",
			"fencing_token": "1",
			"config_handle": "cfg",
		},
		"config": map[string]any{
			"account_name": "Scope Account",
			"zone_ids":     []string{"z-1", " "},
			"limits": map[string]any{
				"maxRecordsPerClaim":  50,
				"maxPayloadBytes":     8192,
				"claimTimeoutSeconds": 30,
				"maxPageBytes":        65536,
			},
		},
	})
	plan, err := parseSDKStdio(bytes.NewReader(rawValid))
	if err != nil {
		t.Fatalf("parseSDKStdio(valid) error = %v", err)
	}
	if !plan.liveMode || plan.accountID != "acct-scope-9" || plan.accountName != "Scope Account" || len(plan.zoneIDs) != 1 || plan.zoneIDs[0] != "z-1" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if plan.claim.ComponentID != collector.ComponentID || plan.limits.MaxRecordsPerClaim != 50 {
		t.Fatalf("normalized claim/limits unexpected: %+v / %+v", plan.claim, plan.limits)
	}

	// Padded protocol_version is accepted by stdio.RequireProtocol; unknown fields
	// and credential-bearing malformed URLs fail closed without leaking secrets.
	paddedReq, _ := json.Marshal(map[string]any{
		"protocol_version": "  collector-sdk/v1alpha3  ",
		"claim":            demoClaim(),
		"config":           map[string]any{"account_id": "acct-pad"},
	})
	paddedPlan, err := parseSDKStdio(bytes.NewReader(paddedReq))
	if err != nil || paddedPlan.protocol != collector.ProtocolVersionV1Alpha3 {
		t.Fatalf("padded protocol plan = (%+v, %v), want %q", paddedPlan, err, collector.ProtocolVersionV1Alpha3)
	}
	if _, err := parseSDKStdio(strings.NewReader(`{"protocol_version":"collector-sdk/v1alpha1","unknown_field":1}`)); err == nil {
		t.Fatal("parseSDKStdio(unknown_field) = nil, want error")
	}
	const malformedSecret = "cf-secret-must-not-leak"
	_, badURLErr := transport.ParseBaseURL("cloudflare", "https://user:"+malformedSecret+"@api.cloudflare.com:notaport")
	if badURLErr == nil {
		t.Fatal("ParseBaseURL(malformed credential URL) = nil, want error")
	}
	if strings.Contains(badURLErr.Error(), malformedSecret) {
		t.Fatalf("ParseBaseURL leaked credential in error: %v", badURLErr)
	}

	invalidPayloads := []string{
		`{not-json`,
		`{"protocol_version":"collector-sdk/v1alpha1"}{"extra":true}`,
		`{"protocol_version":"collector-sdk/v99"}`,
		`{"protocol_version":"collector-sdk/v1alpha1","continuation":{"cursor":"c"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"source":"bad"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"limits":"bad"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"limits":{"maxRecordsPerClaim":"fifty"}}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"limits":{"maxRecordsPerClaim":0}}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"limits":{"maxRecordsPerClaim":1.5}}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"zone_ids":"not-an-array"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"zone_ids":[123]}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"account_id":123}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"account_name":123}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"account_id":"a","base_url":"https://user:pass@api.cloudflare.com/client/v4"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"account_id":"a","api_token_env":"WRONG_ENV"}}`,
		`{"protocol_version":"collector-sdk/v1alpha1","config":{"account_id":"a","source":{"redactionKeyEnv":"WRONG_ENV"}}}`,
	}
	for _, raw := range invalidPayloads {
		if _, err := parseSDKStdio(strings.NewReader(raw)); err == nil {
			t.Errorf("parseSDKStdio(%s) = nil, want error", raw)
		}
	}
}

func TestCLIAndLiveErrorMappingAndTimeout(t *testing.T) {
	t.Parallel()

	// Unknown flag returns error.
	var out, errBuf bytes.Buffer
	if err := run([]string{"--no-such-flag"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatal("unknown flag succeeded, want error")
	}
	// Missing fixture file fails closed and observes stderr health.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"--input", "does-not-exist.json"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatal("missing input succeeded, want error")
	}
	if !strings.Contains(errBuf.String(), "collector health:") {
		t.Fatalf("stderr missing health line: %s", errBuf.String())
	}

	// Missing redaction key in live mode fails closed.
	tokOnly := func(k string) (string, bool) {
		if k == cloudflareAuthEnv {
			return "cf-tok", true
		}
		return "", false
	}
	reqBytes, _ := json.Marshal(sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Config:          map[string]any{"account_id": "acct-1", "base_url": "https://api.cloudflare.com/client/v4"},
	})
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"--sdk-stdio"}, bytes.NewReader(reqBytes), &out, &errBuf, tokOnly); err == nil {
		t.Fatal("missing redaction key succeeded, want error")
	}

	// Live HTTP 401 -> ResultTerminal; HTTP 503 -> ResultRetryable.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unauth/zones" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-tok", true
		case redactionKeyEnv:
			return "rk-material", true
		default:
			return "", false
		}
	}
	for _, tc := range []struct {
		prefix    string
		wantState sdk.ResultState
	}{
		{"/unauth", sdk.ResultTerminal},
		{"/unavail", sdk.ResultRetryable},
	} {
		rBytes, _ := json.Marshal(sdkRequest{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           demoClaim(),
			Config:          map[string]any{"account_id": "acct-1", "base_url": srv.URL + tc.prefix},
		})
		out.Reset()
		errBuf.Reset()
		if err := run([]string{"--sdk-stdio"}, bytes.NewReader(rBytes), &out, &errBuf, liveEnv); err != nil {
			t.Fatalf("%s run() error = %v", tc.prefix, err)
		}
		var res sdk.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.State != tc.wantState {
			t.Fatalf("%s state = %s, want %s", tc.prefix, res.State, tc.wantState)
		}
	}

	// SDK stdio terminal helpers & timeout path.
	if got := stdio.TerminalCause(sdk.Result{}); got != "claim-terminal" {
		t.Fatalf("TerminalCause(empty) = %q, want claim-terminal", got)
	}
	if got := stdio.FirstLine("line1\nline2"); got != "line1" {
		t.Fatalf("FirstLine = %q, want line1", got)
	}
	if _, _, err := runCollectWithTimeout(context.Background(), func(ctx context.Context) (sdk.Result, string, error) {
		<-ctx.Done()
		return sdk.Result{}, "", ctx.Err()
	}, collector.ResourceUse{ClaimTimeoutSeconds: 1}); err == nil || !strings.Contains(err.Error(), "wall-time bound") {
		t.Fatalf("timeout err = %v", err)
	}

	// Blank redaction key fails closed.
	blankKeyEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-tok", true
		case redactionKeyEnv:
			return "   ", true
		default:
			return "", false
		}
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"--sdk-stdio"}, bytes.NewReader(reqBytes), &out, &errBuf, blankKeyEnv); err == nil {
		t.Fatal("blank redaction key succeeded, want error")
	}

	// Seed error paths: unexpected positional arg and non-directory destination file.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"seed", "--dest", t.TempDir(), "unexpected"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatal("seed unexpected arg succeeded")
	}
	fileDest := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileDest, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"seed", "--dest", fileDest}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatal("seed file destination succeeded")
	}
}

func TestStdioLiveHonorsMaxRecordsPerClaim(t *testing.T) {
	t.Parallel()

	const totalDNSRecords = 5002
	dnsRecords := make([]map[string]any, totalDNSRecords)
	for i := range totalDNSRecords {
		dnsRecords[i] = map[string]any{
			"id":        fmt.Sprintf("rec-%05d", i),
			"name":      fmt.Sprintf("h%d.example.com", i),
			"type":      "A",
			"proxied":   false,
			"proxiable": true,
			"content":   "198.51.100.1",
			"ttl":       300,
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-limit"}}},
			})
		case "/zones/z-1/settings":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{{"id": "ssl", "value": "strict"}}})
		case "/zones/z-1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  dnsRecords,
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-tok", true
		case redactionKeyEnv:
			return "rk-material", true
		default:
			return "", false
		}
	}

	// Raised maxRecordsPerClaim (above DefaultMaxRecords=5000) collects all 5002 DNS records + 1 zone without truncation.
	wantFacts := 2 * (totalDNSRecords + 1)
	raisedReq, _ := json.Marshal(sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Config: map[string]any{
			"account_id": "acct-limit",
			"base_url":   srv.URL,
			"limits":     map[string]any{"maxRecordsPerClaim": wantFacts + 10},
		},
	})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, bytes.NewReader(raisedReq), &stdout, &stderr, liveEnv); err != nil {
		t.Fatalf("run(raised maxRecordsPerClaim) error = %v\nstderr=%s", err, stderr.String())
	}
	var raisedRes sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &raisedRes); err != nil {
		t.Fatalf("decode raised result: %v", err)
	}
	if raisedRes.State != sdk.ResultComplete || len(raisedRes.Facts) != wantFacts {
		t.Fatalf("raised limit state=%s facts=%d, want complete/%d", raisedRes.State, len(raisedRes.Facts), wantFacts)
	}

	// Small maxRecordsPerClaim still triggers fact-budget-exceeded via ClaimedSource.
	tightReq, _ := json.Marshal(sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Config: map[string]any{
			"account_id": "acct-limit",
			"base_url":   srv.URL,
			"limits":     map[string]any{"maxRecordsPerClaim": 2},
		},
	})
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"--sdk-stdio"}, bytes.NewReader(tightReq), &stdout, &stderr, liveEnv); err != nil {
		t.Fatalf("run(tight maxRecordsPerClaim) error = %v\nstderr=%s", err, stderr.String())
	}
	var tightRes sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &tightRes); err != nil {
		t.Fatalf("decode tight result: %v", err)
	}
	if tightRes.State != sdk.ResultTerminal || len(tightRes.Statuses) == 0 || tightRes.Statuses[0].FailureClass != "fact-budget-exceeded" {
		t.Fatalf("tight limit result = %+v, want terminal fact-budget-exceeded", tightRes)
	}

	if got := clientMaxRecordsForLimits(collector.ResourceUse{MaxRecordsPerClaim: 0}); got != 0 {
		t.Fatalf("clientMaxRecordsForLimits(0) = %d, want 0", got)
	}
	if got := clientMaxRecordsForLimits(collector.ResourceUse{MaxRecordsPerClaim: 100}); got != 51 {
		t.Fatalf("clientMaxRecordsForLimits(100) = %d, want 51", got)
	}
	if got := clientMaxRecordsForLimits(collector.ResourceUse{MaxRecordsPerClaim: 5000}); got != 2501 {
		t.Fatalf("clientMaxRecordsForLimits(5000) = %d, want 2501", got)
	}
	if got := clientMaxRecordsForLimits(collector.ResourceUse{MaxRecordsPerClaim: math.MaxInt}); got != math.MaxInt {
		t.Fatalf("clientMaxRecordsForLimits(MaxInt) = %d, want MaxInt", got)
	}
}

func TestRejectEmbeddedConfigSecretsRecursive(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		cfg      map[string]any
		wantPath string
	}{
		{
			name:     "top-level secret",
			cfg:      map[string]any{"api_token": "raw"},
			wantPath: "api_token",
		},
		{
			name: "nested map secret",
			cfg: map[string]any{
				"source": map[string]any{"api_token": "raw"},
			},
			wantPath: "source.api_token",
		},
		{
			name: "slice of map secret",
			cfg: map[string]any{
				"items": []any{
					map[string]any{"name": "ok"},
					map[string]any{"redaction_key": "raw"},
				},
			},
			wantPath: "items[1].redaction_key",
		},
		{
			name: "deeply nested mixed map and slice",
			cfg: map[string]any{
				"outer": map[string]any{
					"nested": []any{
						map[string]any{"Password": "raw"},
					},
				},
			},
			wantPath: "outer.nested[0].Password",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := rejectEmbeddedConfigSecrets(tc.cfg)
			if err == nil {
				t.Fatalf("rejectEmbeddedConfigSecrets(%s) = nil, want error mentioning %q", tc.name, tc.wantPath)
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Fatalf("error = %q, want dotted path %q", err.Error(), tc.wantPath)
			}
		})
	}

	// Excessively deep nesting fails closed instead of recursing unboundedly.
	deep := map[string]any{"leaf": "ok"}
	for range 40 {
		deep = map[string]any{"next": deep}
	}
	if err := rejectEmbeddedConfigSecrets(deep); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("rejectEmbeddedConfigSecrets(deep) = %v, want depth error", err)
	}

	// Safe nested config passes.
	safe := map[string]any{
		"account_id":    "acct-1",
		"api_token_env": cloudflareAuthEnv,
		"source":        map[string]any{"redactionKeyEnv": redactionKeyEnv},
		"items":         []any{map[string]any{"zone": "z-1"}},
	}
	if err := rejectEmbeddedConfigSecrets(safe); err != nil {
		t.Fatalf("rejectEmbeddedConfigSecrets(safe) = %v, want nil", err)
	}
}

func TestCheckedInExampleConfigsParse(t *testing.T) {
	t.Parallel()

	liveRaw, err := os.ReadFile(filepath.Join("..", "..", "config.example.json"))
	if err != nil {
		t.Fatalf("read config.example.json: %v", err)
	}
	livePlan, err := parseSDKStdio(bytes.NewReader(liveRaw))
	if err != nil {
		t.Fatalf("parseSDKStdio(config.example.json) error = %v", err)
	}
	if !livePlan.liveMode || livePlan.protocol != collector.ProtocolVersionV1Alpha3 {
		t.Fatalf("config.example.json plan = (live=%v, protocol=%q), want live + %q",
			livePlan.liveMode, livePlan.protocol, collector.ProtocolVersionV1Alpha3)
	}
	if livePlan.accountID == "" || len(livePlan.zoneIDs) == 0 || livePlan.baseURL == "" {
		t.Fatalf("config.example.json missing live fields: %+v", livePlan)
	}

	quickRaw, err := os.ReadFile(filepath.Join("..", "..", "examples", "quickstart-request.json"))
	if err != nil {
		t.Fatalf("read examples/quickstart-request.json: %v", err)
	}
	quickPlan, err := parseSDKStdio(bytes.NewReader(quickRaw))
	if err != nil {
		t.Fatalf("parseSDKStdio(examples/quickstart-request.json) error = %v", err)
	}
	if quickPlan.liveMode || quickPlan.protocol != collector.ProtocolVersionV1Alpha3 {
		t.Fatalf("quickstart-request.json plan = (live=%v, protocol=%q), want fixture + %q",
			quickPlan.liveMode, quickPlan.protocol, collector.ProtocolVersionV1Alpha3)
	}
	if quickPlan.inputPath != "testdata/complete.json" {
		t.Fatalf("quickstart-request.json inputPath = %q, want testdata/complete.json", quickPlan.inputPath)
	}
	if _, err := os.Stat(filepath.Join("..", "..", quickPlan.inputPath)); err != nil {
		t.Fatalf("quickstart-request.json inputPath does not exist: %v", err)
	}
}

func TestParseSDKStdioNullAsAbsentAndZoneIDsArrayOnly(t *testing.T) {
	t.Parallel()

	// JSON null values for optional string, slice, number, and parent map fields
	// are treated identically to absent fields and fall back to defaults.
	rawNulls := `{"protocol_version":"collector-sdk/v1alpha3","claim":{"scope":{"id":"cloudflare:account:acct-null","kind":"cloudflare_account"}},"config":{"account_id":null,"account_name":null,"zone_ids":null,"base_url":null,"api_token_env":null,"freshness":{"previousDigest":null},"source":null,"limits":{"maxRecordsPerClaim":null,"maxPayloadBytes":null,"claimTimeoutSeconds":null,"maxPageBytes":null}}}`
	plan, err := parseSDKStdio(strings.NewReader(rawNulls))
	if err != nil {
		t.Fatalf("parseSDKStdio(null optional fields) error = %v", err)
	}
	defaults := collector.DefaultResourceUse()
	if !plan.liveMode || plan.accountID != "acct-null" || plan.accountName != "" || plan.zoneIDs != nil || plan.previousDigest != "" || plan.limits != defaults {
		t.Fatalf("null optional fields plan = %+v, want defaults with accountID=acct-null", plan)
	}

	// Nested leaf nulls under non-null parent objects also resolve as absent.
	rawLeafNulls := `{"protocol_version":"collector-sdk/v1alpha3","claim":{"scope":{"id":"cloudflare:account:acct-leaf","kind":"cloudflare_account"}},"config":{"source":{"input":null,"sourceURI":null,"redactionKeyEnv":null},"limits":null}}`
	leafPlan, err := parseSDKStdio(strings.NewReader(rawLeafNulls))
	if err != nil || !leafPlan.liveMode || leafPlan.accountID != "acct-leaf" || leafPlan.limits != defaults {
		t.Fatalf("leaf null optional fields = (%+v, %v), want live defaults", leafPlan, err)
	}

	// zone_ids accepts only a JSON array of strings (never CSV strings, objects, booleans, or non-string elements).
	for _, badZoneIDs := range []string{`"z-1,z-2"`, `{"0":"z-1"}`, `true`, `123`, `["z-1",null]`, `["z-1",42]`} {
		raw := fmt.Sprintf(`{"protocol_version":"collector-sdk/v1alpha3","config":{"account_id":"acct-1","zone_ids":%s}}`, badZoneIDs)
		if _, err := parseSDKStdio(strings.NewReader(raw)); err == nil {
			t.Errorf("parseSDKStdio(zone_ids=%s) = nil, want array-only rejection", badZoneIDs)
		}
	}
}
