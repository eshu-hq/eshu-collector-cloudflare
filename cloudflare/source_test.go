// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func testClaim(generationID string) sdk.Claim {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	return sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "cf-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "cloudflare:account:acct-example-001", Kind: "cloudflare_account"},
		SourceRunID:   "run-1",
		GenerationID:  generationID,
		WorkItemID:    "work-1",
		FencingToken:  "1",
		Attempt:       1,
		Deadline:      now.Add(time.Hour),
		ConfigHandle:  "config:cf-primary",
	}
}

func validSourceGrant(now time.Time) grant.Grant {
	kinds := make([]grant.KindGrant, 0, len(grant.CoveredKinds()))
	for _, k := range grant.CoveredKinds() {
		kinds = append(kinds, grant.KindGrant{Kind: k, SchemaVersions: []string{grant.SchemaVersionV1}})
	}
	return grant.Grant{
		ProducerID: grant.ProducerID,
		Version:    grant.Version,
		Scope:      grant.Scope,
		Kinds:      kinds,
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
}

func loadTestFixtureProvider(t *testing.T) *FixtureProvider {
	t.Helper()
	f, err := os.Open("../testdata/complete.json")
	if err != nil {
		t.Fatalf("os.Open(complete.json) error = %v", err)
	}
	defer func() { _ = f.Close() }()
	provider, err := LoadFixtureProvider(f)
	if err != nil {
		t.Fatalf("LoadFixtureProvider() error = %v", err)
	}
	return provider
}

func TestSourceCollectFixtureAndUnchangedAndBudgets(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	provider := loadTestFixtureProvider(t)
	key := testRedactionKey(t)

	src, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            provider,
		RedactionKey:        key,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	res, digest, err := src.Collect(context.Background(), testClaim("gen-1"), validSourceGrant(now))
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if res.State != sdk.ResultComplete || digest == "" || len(res.Facts) != 12 {
		t.Fatalf("result = (state=%s, digest=%q, facts=%d), want complete/non-empty/12", res.State, digest, len(res.Facts))
	}
	for _, fact := range res.Facts {
		if err := sdk.ValidateShareSafeKeys(fact.Payload); err != nil {
			t.Fatalf("fact %s failed share-safe key validation: %v", fact.Kind, err)
		}
	}

	// PreviousDigest matching current digest short-circuits to ResultUnchanged.
	unchangedSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		PreviousDigest:      digest,
		Provider:            provider,
		RedactionKey:        key,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	uRes, uDig, err := unchangedSrc.Collect(context.Background(), testClaim("gen-2"), grant.Grant{})
	if err != nil || uRes.State != sdk.ResultUnchanged || len(uRes.Facts) != 0 || uDig != digest {
		t.Fatalf("unchanged = (%s, facts=%d, dig=%q, err=%v)", uRes.State, len(uRes.Facts), uDig, err)
	}

	// MaxRecordsPerClaim budget exceeded -> ResultTerminal.
	budgetSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            provider,
		RedactionKey:        key,
		Limits:              collector.ResourceUse{MaxRecordsPerClaim: 2, MaxPayloadBytes: 65536, ClaimTimeoutSeconds: 60},
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	bRes, _, err := budgetSrc.Collect(context.Background(), testClaim("gen-3"), grant.Grant{})
	if err != nil || bRes.State != sdk.ResultTerminal || len(bRes.Facts) != 0 {
		t.Fatalf("budget exceeded = (%s, facts=%d, err=%v)", bRes.State, len(bRes.Facts), err)
	}
	if bRes.Statuses[0].FailureClass != FailureClassFactBudgetExceeded {
		t.Fatalf("failure class = %q, want %s", bRes.Statuses[0].FailureClass, FailureClassFactBudgetExceeded)
	}
}

func TestSourceEnforcesGrantFencingAndProviderErrorMapping(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	provider := loadTestFixtureProvider(t)
	key := testRedactionKey(t)
	tracker := NewGenerationTracker()

	src, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            provider,
		RedactionKey:        key,
		Tracker:             tracker,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	badGrant := validSourceGrant(now)
	badGrant.ExpiresAt = now.Add(-time.Minute)
	if _, _, err := src.Collect(context.Background(), testClaim("gen-1"), badGrant); !errors.Is(err, grant.ErrDenied) {
		t.Fatalf("expired grant error = %v, want ErrDenied", err)
	} else if res, ok := ResultFromError(testClaim("gen-1"), now, err); !ok || res.State != sdk.ResultTerminal || res.Statuses[0].FailureClass != FailureClassGrantDenied {
		t.Fatalf("ResultFromError(grant) = (%+v, %v)", res, ok)
	}

	claim5 := testClaim("gen-5")
	claim5.FencingToken = "5"
	if _, _, err := src.Collect(context.Background(), claim5, grant.Grant{}); err != nil {
		t.Fatalf("claim5 error = %v", err)
	}
	claim4 := testClaim("gen-4")
	claim4.FencingToken = "4"
	if _, _, err := src.Collect(context.Background(), claim4, grant.Grant{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale claim error = %v, want ErrStaleGeneration", err)
	}

	// HTTP 429 from live client maps to ResultRetryable with RetryAfterSeconds.
	rlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer rlSrv.Close()
	rlClient, _ := NewClient(ClientConfig{BaseURL: rlSrv.URL, Token: "tok"})
	rlSrc, _ := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            rlClient,
		RedactionKey:        key,
		Now:                 func() time.Time { return now },
	})
	_, _, err = rlSrc.Collect(context.Background(), testClaim("gen-rl"), grant.Grant{})
	var failure transport.ProviderFailure
	if !errors.As(err, &failure) || failure.FailureClass() != string(transport.FailureRateLimited) {
		t.Fatalf("429 error = %v, want FailureRateLimited", err)
	}
	res, ok := ResultFromError(testClaim("gen-rl"), now, err)
	if !ok || res.State != sdk.ResultRetryable || res.Statuses[0].RetryAfterSeconds != 20 {
		t.Fatalf("ResultFromError(429) = (%+v, %v)", res, ok)
	}
}

func TestSourceLogsClaimOutcomeOnFailures(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	provider := loadTestFixtureProvider(t)
	key := testRedactionKey(t)

	parseLastLog := func(t *testing.T, buf *bytes.Buffer) map[string]any {
		t.Helper()
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) == 0 || lines[len(lines)-1] == "" {
			t.Fatalf("expected structured claim log entry, got empty buffer")
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
			t.Fatalf("unmarshal claim log %q: %v", lines[len(lines)-1], err)
		}
		return entry
	}

	assertLogOutcome := func(t *testing.T, buf *bytes.Buffer, wantOutcome, wantFailureClass string) {
		t.Helper()
		entry := parseLastLog(t, buf)
		if entry["msg"] != "cloudflare claim collected" {
			t.Fatalf("log msg = %v, want cloudflare claim collected", entry["msg"])
		}
		if entry["outcome"] != wantOutcome {
			t.Fatalf("log outcome = %v, want %q (full=%v)", entry["outcome"], wantOutcome, entry)
		}
		if entry["failure_class"] != wantFailureClass {
			t.Fatalf("log failure_class = %v, want %q (full=%v)", entry["failure_class"], wantFailureClass, entry)
		}
	}

	// 1. Grant denial logs outcome=terminal, failure_class=grant_denied.
	var grantLog bytes.Buffer
	tracker := NewGenerationTracker()
	src, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            provider,
		RedactionKey:        key,
		Tracker:             tracker,
		Logger:              slog.New(slog.NewJSONHandler(&grantLog, nil)),
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredGrant := validSourceGrant(now)
	expiredGrant.ExpiresAt = now.Add(-time.Minute)
	if _, _, err := src.Collect(context.Background(), testClaim("gen-grant"), expiredGrant); !errors.Is(err, grant.ErrDenied) {
		t.Fatalf("expired grant err = %v, want ErrDenied", err)
	}
	assertLogOutcome(t, &grantLog, "terminal", FailureClassGrantDenied)

	// 2. Stale fencing logs outcome=terminal, failure_class=stale_generation.
	claimHigh := testClaim("gen-high")
	claimHigh.FencingToken = "10"
	if _, _, err := src.Collect(context.Background(), claimHigh, grant.Grant{}); err != nil {
		t.Fatalf("claimHigh err = %v", err)
	}
	grantLog.Reset()
	claimLow := testClaim("gen-low")
	claimLow.FencingToken = "9"
	if _, _, err := src.Collect(context.Background(), claimLow, grant.Grant{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("claimLow err = %v, want ErrStaleGeneration", err)
	}
	assertLogOutcome(t, &grantLog, "terminal", FailureClassStaleGeneration)

	// 3. Payload budget exceeded logs outcome=terminal, failure_class=payload-budget-exceeded.
	var payloadLog bytes.Buffer
	payloadSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            provider,
		RedactionKey:        key,
		Limits:              collector.ResourceUse{MaxRecordsPerClaim: 100, MaxPayloadBytes: 10, ClaimTimeoutSeconds: 60},
		Logger:              slog.New(slog.NewJSONHandler(&payloadLog, nil)),
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	pRes, _, err := payloadSrc.Collect(context.Background(), testClaim("gen-payload"), grant.Grant{})
	if err != nil || pRes.State != sdk.ResultTerminal {
		t.Fatalf("payload budget = (%+v, %v)", pRes, err)
	}
	assertLogOutcome(t, &payloadLog, "terminal", FailureClassPayloadBudgetExceeded)

	// 4. Provider HTTP 401 logs secret-free WARN provider failure + outcome=terminal, failure_class=auth_denied.
	const testSecretToken = "cf-secret-token-must-not-log"
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()
	var authLog bytes.Buffer
	authClient, err := NewClient(ClientConfig{BaseURL: unauthSrv.URL, Token: testSecretToken})
	if err != nil {
		t.Fatal(err)
	}
	authSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            authClient,
		RedactionKey:        key,
		Logger:              slog.New(slog.NewJSONHandler(&authLog, nil)),
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authSrc.Collect(context.Background(), testClaim("gen-401"), grant.Grant{}); err == nil {
		t.Fatal("401 collect succeeded, want error")
	}
	rawAuthLogs := authLog.String()
	for _, forbidden := range []string{testSecretToken, unauthSrv.URL, "acct-example-001"} {
		if strings.Contains(rawAuthLogs, forbidden) {
			t.Fatalf("provider failure logs leaked %q: %s", forbidden, rawAuthLogs)
		}
	}
	var foundWarn bool
	for _, line := range strings.Split(strings.TrimSpace(rawAuthLogs), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if entry["msg"] == "cloudflare provider request failed" {
			foundWarn = true
			if entry["level"] != "WARN" || entry["operation"] != "list_zones" || entry["http_status"] != float64(http.StatusUnauthorized) || entry["failure_class"] != string(transport.FailureAuthDenied) {
				t.Fatalf("provider failure warn log = %+v, want level=WARN operation=list_zones http_status=401 failure_class=auth_denied", entry)
			}
		}
	}
	if !foundWarn {
		t.Fatalf("missing provider failure WARN log in output: %s", rawAuthLogs)
	}
	assertLogOutcome(t, &authLog, "terminal", string(transport.FailureAuthDenied))
}
