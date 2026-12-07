// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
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
