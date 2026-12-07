// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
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
		if k == apiTokenEnv {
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
		case apiTokenEnv:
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

	// Digest helpers & timeout path.
	if got := terminalCause(sdk.Result{}); got != "claim-terminal" {
		t.Fatalf("terminalCause(empty) = %q, want claim-terminal", got)
	}
	if got := firstLine("line1\nline2"); got != "line1" {
		t.Fatalf("firstLine = %q, want line1", got)
	}
	if _, _, err := runCollectWithTimeout(func(ctx context.Context) (sdk.Result, string, error) {
		<-ctx.Done()
		return sdk.Result{}, "", ctx.Err()
	}, collector.ResourceUse{ClaimTimeoutSeconds: 1}); err == nil || !strings.Contains(err.Error(), "wall-time bound") {
		t.Fatalf("timeout err = %v", err)
	}

	// Blank redaction key fails closed.
	blankKeyEnv := func(k string) (string, bool) {
		switch k {
		case apiTokenEnv:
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
	if _, err := stampImage([]byte("apiVersion: eshu.dev/v1alpha1\n"), "ghcr.io/eshu-hq/c@sha256:"+strings.Repeat("a", 64)); err == nil {
		t.Fatal("stampImage without image line succeeded")
	}
}
