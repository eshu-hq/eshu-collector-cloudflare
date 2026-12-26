// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

func testPagingResult(state sdk.ResultState, count int) sdk.Result {
	observed := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "cf-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "cloudflare:account:acct-1", Kind: "cloudflare_account"},
		SourceRunID:   "run-1",
		GenerationID:  "gen-1",
		WorkItemID:    "work-1",
		FencingToken:  "1",
		Attempt:       1,
		Deadline:      observed.Add(time.Hour),
		ConfigHandle:  "config:cf-primary",
	}
	facts := make([]sdk.Fact, 0, count)
	for i := range count {
		key := "cloudflare:cloudflare_zone:acct-1:zone-" + string(rune('a'+i))
		facts = append(facts, sdk.Fact{
			Kind:             "cloudflare_zone",
			SchemaVersion:    "1.0.0",
			StableKey:        key,
			SourceConfidence: sdk.SourceConfidenceReported,
			ObservedAt:       observed,
			SourceRef: sdk.SourceRef{
				SourceSystem: SourceSystem,
				ScopeID:      claim.Scope.ID,
				GenerationID: claim.GenerationID,
				FactKey:      key,
				URI:          "https://api.cloudflare.com/client/v4",
				RecordID:     "zone-" + string(rune('a'+i)),
			},
			Payload: map[string]any{"account_id": "acct-1", "zone_id": "zone", "zone_name": "example.com", "status": "active"},
		})
	}
	statuses := []sdk.Status{{Class: sdk.StatusComplete, FactCount: count, SourceLatencyMS: 12}}
	if state == sdk.ResultPartial {
		statuses = []sdk.Status{{Class: sdk.StatusWarning, Partial: true, WarningCount: 1, FactCount: count, SourceLatencyMS: 12}}
	}
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           state,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observed, FreshnessHint: "snapshot"},
		Facts:           facts,
		Statuses:        statuses,
	}
}

func TestPaginateV1Alpha1Passthrough(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, 3)
	res, page, err := PaginateResult(input, sdk.ProtocolVersionV1Alpha1, nil, 0)
	if err != nil {
		t.Fatalf("PaginateResult(v1alpha1) error = %v", err)
	}
	if page != nil {
		t.Fatalf("v1alpha1 page = %+v, want nil", page)
	}
	if res.ProtocolVersion != sdk.ProtocolVersionV1Alpha1 || len(res.Facts) != 3 {
		t.Fatalf("v1alpha1 result mismatch: %+v", res)
	}
	if _, _, err := PaginateResult(input, sdk.ProtocolVersionV1Alpha1, &PageContinuation{Cursor: "abc"}, 0); err == nil {
		t.Fatal("expected error for continuation on v1alpha1")
	}
}

func TestPaginateV1Alpha3SingleAndMultiPageWalk(t *testing.T) {
	t.Parallel()

	bound, err := PageBoundForStdout(DefaultStdoutLimitBytes)
	if err != nil || bound != DefaultMaxPageBytes {
		t.Fatalf("PageBoundForStdout() = %d, %v, want %d", bound, err, DefaultMaxPageBytes)
	}
	if _, err := PageBoundForStdout(1024); err == nil {
		t.Fatal("PageBoundForStdout(small) = nil, want error")
	}

	input := testPagingResult(sdk.ResultPartial, 4)
	onePage, p0, err := PaginateResult(input, ProtocolVersionV1Alpha3, nil, DefaultMaxPageBytes)
	if err != nil {
		t.Fatalf("PaginateResult(single) error = %v", err)
	}
	if p0 == nil || p0.More || p0.Cursor != "" || p0.TotalFacts != 4 || len(onePage.Facts) != 4 {
		t.Fatalf("single page = %+v, facts=%d", p0, len(onePage.Facts))
	}

	factSize, err := FactWireBytes(input.Facts[0])
	if err != nil {
		t.Fatalf("FactWireBytes() error = %v", err)
	}
	pageBound := int64(factSize + 10)
	var reassembled []sdk.Fact
	var cursor *PageContinuation
	for pageIndex := 0; ; pageIndex++ {
		res, page, err := PaginateResult(input, ProtocolVersionV1Alpha3, cursor, pageBound)
		if err != nil {
			t.Fatalf("PaginateResult(page %d) error = %v", pageIndex, err)
		}
		if page == nil || page.PageIndex != pageIndex || page.TotalFacts != 4 {
			t.Fatalf("page %d envelope = %+v", pageIndex, page)
		}
		if len(res.Statuses) == 0 || !res.Statuses[0].Partial {
			t.Fatalf("page %d missing partial warning status: %+v", pageIndex, res.Statuses)
		}
		reassembled = append(reassembled, res.Facts...)
		if !page.More {
			if page.Cursor != "" {
				t.Fatalf("final page has cursor %q", page.Cursor)
			}
			break
		}
		cursor = &PageContinuation{Cursor: page.Cursor}
	}
	if len(reassembled) != 4 {
		t.Fatalf("reassembled %d facts, want 4", len(reassembled))
	}
}

func TestPaginateRejectsMalformedAndStaleCursors(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, 3)
	factSize, err := FactWireBytes(input.Facts[0])
	if err != nil {
		t.Fatal(err)
	}
	_, p0, err := PaginateResult(input, ProtocolVersionV1Alpha3, nil, int64(factSize+10))
	if err != nil || p0 == nil || !p0.More {
		t.Fatalf("expected multi-page start, got %+v, %v", p0, err)
	}

	// Drift in fact set fails closed.
	shrunk := testPagingResult(sdk.ResultComplete, 2)
	if _, _, err := PaginateResult(shrunk, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, int64(factSize+10)); err == nil {
		t.Fatal("expected error on drifted fact set")
	}
	// Empty re-collection fails closed.
	empty := testPagingResult(sdk.ResultComplete, 0)
	if _, _, err := PaginateResult(empty, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, int64(factSize+10)); err == nil {
		t.Fatal("expected error on empty re-collection with cursor")
	}
	// Generation mismatch fails closed.
	otherGen := testPagingResult(sdk.ResultComplete, 3)
	otherGen.Generation.ID = "gen-other"
	if _, _, err := PaginateResult(otherGen, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, int64(factSize+10)); err == nil {
		t.Fatal("expected error on generation mismatch")
	}
	// Tighter page bound on resume fails closed.
	if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, 1); err == nil {
		t.Fatal("expected error when resumed page exceeds tighter page bound")
	}

	badCursors := []string{"", "!!!not-base64", "e30"}
	for _, bad := range badCursors {
		if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: bad}, int64(factSize+10)); err == nil {
			t.Errorf("expected rejection for bad cursor %q", bad)
		}
	}
	marshalRawCursor := func(payload any) string {
		t.Helper()
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal raw cursor: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	// Version skew cursor fails closed.
	v1Cursor := marshalRawCursor(map[string]any{
		"version": 1, "next_page": 1, "total_facts": 3, "generation_id": "gen-1", "digest": "d", "page_sizes": []int{1, 1, 1},
	})
	if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: v1Cursor}, int64(factSize+10)); err == nil || !errors.Is(err, paging.ErrInvalidCursor) || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected version rejection, got %v", err)
	}
	// Out-of-bounds NextPage fails closed on wire decode (not blank cursor).
	oobCursor := marshalRawCursor(pageCursor{Version: paging.CursorVersion, NextPage: 9, TotalFacts: 3, GenerationID: "gen-1", Digest: PageDigest(input.Facts), PageSizes: []int{1, 1, 1}})
	if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: oobCursor}, int64(factSize+10)); err == nil || !errors.Is(err, paging.ErrInvalidCursor) || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("expected out-of-bounds NextPage rejection, got %v", err)
	}
	// Non-positive page size inside cursor fails closed on wire decode.
	zeroSizeCursor := marshalRawCursor(pageCursor{Version: paging.CursorVersion, NextPage: 1, TotalFacts: 3, GenerationID: "gen-1", Digest: PageDigest(input.Facts), PageSizes: []int{0, 3}})
	if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: zeroSizeCursor}, int64(factSize+10)); err == nil || !errors.Is(err, paging.ErrInvalidCursor) || !strings.Contains(err.Error(), "must be positive") {
		t.Fatalf("expected empty pinned page rejection, got %v", err)
	}
}

func TestPaginateOversizeFactAndNonPageableStates(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, 2)
	res, page, err := PaginateResult(input, ProtocolVersionV1Alpha3, nil, 1)
	if err != nil {
		t.Fatalf("PaginateResult(oversize) error = %v", err)
	}
	if page != nil || res.State != sdk.ResultTerminal {
		t.Fatalf("oversize result = (%v, %+v), want terminal/nil", res.State, page)
	}
	if len(res.Statuses) != 1 || res.Statuses[0].FailureClass != FailureClassPageBudgetExceeded {
		t.Fatalf("oversize statuses = %+v, want %s", res.Statuses, FailureClassPageBudgetExceeded)
	}

	unchanged := testPagingResult(sdk.ResultUnchanged, 0)
	unchanged.State = sdk.ResultUnchanged
	res, page, err = PaginateResult(unchanged, ProtocolVersionV1Alpha3, nil, 0)
	if err != nil || page != nil || res.ProtocolVersion != ProtocolVersionV1Alpha3 {
		t.Fatalf("unchanged = (%+v, %+v, %v)", res, page, err)
	}
	if _, _, err := PaginateResult(unchanged, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: "abc"}, 0); err == nil {
		t.Fatal("expected error resuming non-pageable result")
	}

	// Zero page bound with non-empty facts exercises effectivePageBound(0) and ResultComplete empty statuses.
	complete := testPagingResult(sdk.ResultComplete, 2)
	complete.Statuses = nil
	complete.Facts[1].StableKey = complete.Facts[0].StableKey // exercises tie-breaker in sdkpaging.CanonicalFactOrder
	complete.Facts[1].Kind = complete.Facts[0].Kind
	res, page, err = PaginateResult(complete, ProtocolVersionV1Alpha3, nil, 0)
	if err != nil || page == nil || page.TotalFacts != 2 {
		t.Fatalf("PaginateResult(complete, 0) = (%+v, %+v, %v)", res, page, err)
	}

	// Partial multi-page result with warning fact exercises warning counting and empty Statuses branch.
	partial := testPagingResult(sdk.ResultPartial, 2)
	partial.Facts[1].Kind = "cloudflare_collection_warning"
	factSize, err := FactWireBytes(partial.Facts[0])
	if err != nil {
		t.Fatal(err)
	}
	pRes, pPage, err := PaginateResult(partial, ProtocolVersionV1Alpha3, nil, int64(factSize+40))
	if err != nil || pPage == nil || !pPage.More {
		t.Fatalf("PaginateResult(partial multi) = (%+v, %+v, %v)", pRes, pPage, err)
	}
	completeNoStatus := testPagingResult(sdk.ResultComplete, 2)
	completeNoStatus.Statuses = nil
	csz, _ := FactWireBytes(completeNoStatus.Facts[0])
	cRes, cPage, err := PaginateResult(completeNoStatus, ProtocolVersionV1Alpha3, nil, int64(csz+10))
	if err != nil || cPage == nil || !cPage.More || len(cRes.Statuses) != 0 {
		t.Fatalf("PaginateResult(complete multi, nil statuses) = (%+v, %+v, %v)", cRes.Statuses, cPage, err)
	}

	// Verify PagedResult JSON shape matches host pagedWireResult expectations.
	wire, err := json.Marshal(PagedResult{Result: res, Page: &ResultPage{PageIndex: 0, TotalFacts: 0}})
	if err != nil || !strings.Contains(string(wire), `"page"`) {
		t.Fatalf("PagedResult marshal = %s, %v", wire, err)
	}
}

func TestClampMaxPageBytesBoundsAboveHostSafeLimit(t *testing.T) {
	t.Parallel()

	if got := ClampMaxPageBytes(0); got != DefaultMaxPageBytes {
		t.Fatalf("ClampMaxPageBytes(0) = %d, want default %d", got, DefaultMaxPageBytes)
	}
	if got := ClampMaxPageBytes(-10); got != DefaultMaxPageBytes {
		t.Fatalf("ClampMaxPageBytes(-10) = %d, want default %d", got, DefaultMaxPageBytes)
	}
	if got := ClampMaxPageBytes(DefaultStdoutLimitBytes); got != DefaultMaxPageBytes {
		t.Fatalf("ClampMaxPageBytes(%d) = %d, want clamped %d", DefaultStdoutLimitBytes, got, DefaultMaxPageBytes)
	}
	if got := ClampMaxPageBytes(DefaultStdoutLimitBytes * 2); got != DefaultMaxPageBytes {
		t.Fatalf("ClampMaxPageBytes(%d) = %d, want clamped %d", DefaultStdoutLimitBytes*2, got, DefaultMaxPageBytes)
	}
	if got := ClampMaxPageBytes(128 * 1024); got != 128*1024 {
		t.Fatalf("ClampMaxPageBytes(128KiB) = %d, want 131072", got)
	}
}

func TestPaginateRejectsPayloadDriftBetweenPages(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, 3)
	factSize, err := FactWireBytes(input.Facts[0])
	if err != nil {
		t.Fatal(err)
	}
	pageBound := int64(factSize + 10)
	_, p0, err := PaginateResult(input, ProtocolVersionV1Alpha3, nil, pageBound)
	if err != nil || p0 == nil || !p0.More {
		t.Fatalf("expected multi-page start, got %+v, %v", p0, err)
	}

	mutated := testPagingResult(sdk.ResultComplete, 3)
	mutated.Facts[2].Payload = map[string]any{
		"account_id": "acct-1",
		"zone_id":    "zone",
		"zone_name":  "mutated.example.com",
		"status":     "paused",
	}
	_, _, err = PaginateResult(mutated, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, pageBound)
	if err == nil || !strings.Contains(err.Error(), "source moved") {
		t.Fatalf("PaginateResult(payload drift) err = %v, want error containing %q", err, "source moved")
	}
}

func TestPaginateRejectsExceedingHostMaxResultPages(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, DefaultMaxResultPages+1)
	factSize, err := FactWireBytes(input.Facts[0])
	if err != nil {
		t.Fatal(err)
	}
	// One fact per page produces DefaultMaxResultPages+1 pages (> host cap 64).
	res, page, err := PaginateResult(input, ProtocolVersionV1Alpha3, nil, int64(factSize+10))
	if err != nil {
		t.Fatalf("PaginateResult(exceed max pages) error = %v", err)
	}
	if page != nil || res.State != sdk.ResultTerminal {
		t.Fatalf("exceed max pages result = (%v, %+v), want terminal/nil before page 0", res.State, page)
	}
	if len(res.Statuses) != 1 || res.Statuses[0].FailureClass != FailureClassPageBudgetExceeded {
		t.Fatalf("exceed max pages statuses = %+v, want %s", res.Statuses, FailureClassPageBudgetExceeded)
	}

	// Crafted cursor pinning more than DefaultMaxResultPages fails closed.
	sizes := make([]int, DefaultMaxResultPages+1)
	for i := range sizes {
		sizes[i] = 1
	}
	oversizedCursor, err := encodePageCursor(pageCursor{
		Version:         paging.CursorVersion,
		NextPage:        1,
		TotalFacts:      len(input.Facts),
		GenerationID:    input.Generation.ID,
		ObservedAtNanos: input.Generation.ObservedAt.UTC().UnixNano(),
		Digest:          PageDigest(input.Facts),
		PageSizes:       sizes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PaginateResult(input, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: oversizedCursor}, int64(factSize+10)); err == nil {
		t.Fatal("expected rejection for cursor exceeding DefaultMaxResultPages")
	}
}

func TestPaginateDefaultBoundsFitWithinHostMaxResultPages(t *testing.T) {
	t.Parallel()

	defaults := DefaultResourceUse()
	padSize := defaults.MaxPayloadBytes - 256
	if padSize < 1 {
		t.Fatalf("unexpected default MaxPayloadBytes %d", defaults.MaxPayloadBytes)
	}
	pad := strings.Repeat("a", padSize)
	facts := make([]sdk.Fact, defaults.MaxRecordsPerClaim)
	ts := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	for i := range facts {
		facts[i] = sdk.Fact{
			Kind:       "cloudflare_zone",
			StableKey:  fmt.Sprintf("zone-%05d", i),
			ObservedAt: ts,
			Payload: map[string]any{
				"account_id": "acct-scale",
				"zone_id":    fmt.Sprintf("z-%05d", i),
				"zone_name":  pad,
			},
		}
	}
	pages, err := SplitFacts(facts, int64(defaults.MaxPageBytes))
	if err != nil {
		t.Fatalf("SplitFacts(default worst-case bounds) error = %v", err)
	}
	if len(pages) > DefaultMaxResultPages {
		t.Fatalf("default worst-case bounds (%d facts x %d payload bytes, %d page bytes) produced %d pages > host cap %d",
			defaults.MaxRecordsPerClaim, defaults.MaxPayloadBytes, defaults.MaxPageBytes, len(pages), DefaultMaxResultPages)
	}
}

func TestPaginateResumePinsFactObservedAtToGeneration(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 4, 1, 15, 0, 0, 0, time.UTC)
	first := testPagingResult(sdk.ResultComplete, 3)
	first.Generation.ObservedAt = t0
	for i := range first.Facts {
		first.Facts[i].ObservedAt = t0
	}
	factSize, err := FactWireBytes(first.Facts[0])
	if err != nil {
		t.Fatal(err)
	}
	pageBound := int64(factSize + 10)
	_, p0, err := PaginateResult(first, ProtocolVersionV1Alpha3, nil, pageBound)
	if err != nil || p0 == nil || !p0.More {
		t.Fatalf("page 0 = (%+v, %v), want multi-page start", p0, err)
	}

	// Simulate live re-collection 3 hours later with identical payloads.
	recollected := testPagingResult(sdk.ResultComplete, 3)
	recollected.Generation.ObservedAt = t1
	for i := range recollected.Facts {
		recollected.Facts[i].ObservedAt = t1
	}
	r1, p1, err := PaginateResult(recollected, ProtocolVersionV1Alpha3, &PageContinuation{Cursor: p0.Cursor}, pageBound)
	if err != nil || p1 == nil {
		t.Fatalf("page 1 = (%+v, %v), want valid resume page", p1, err)
	}
	if !r1.Generation.ObservedAt.Equal(t0) {
		t.Fatalf("page 1 generation observed_at = %v, want pinned %v", r1.Generation.ObservedAt, t0)
	}
	for i, fact := range r1.Facts {
		if !fact.ObservedAt.Equal(t0) {
			t.Fatalf("page 1 fact[%d].ObservedAt = %v, want pinned %v", i, fact.ObservedAt, t0)
		}
	}
}

func TestCursorCacheKey(t *testing.T) {
	t.Parallel()

	encoded, err := encodePageCursor(pageCursor{
		Version:      paging.CursorVersion,
		NextPage:     1,
		TotalFacts:   4,
		GenerationID: "gen-1",
		Digest:       "abc123",
		PageSizes:    []int{2, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	key1, ok := CursorCacheKey("cloudflare:account:acct-1", encoded)
	if !ok || len(key1) != 64 {
		t.Fatalf("CursorCacheKey() = (%q, %v), want 64-char hex", key1, ok)
	}
	key2, ok := CursorCacheKey("cloudflare:account:acct-2", encoded)
	if !ok || key2 == key1 {
		t.Fatalf("different scope produced same key: %q vs %q", key1, key2)
	}
	if _, ok := CursorCacheKey("", encoded); ok {
		t.Fatal("CursorCacheKey(empty scope) = true, want false")
	}
	if _, ok := CursorCacheKey("cloudflare:account:acct-1", "invalid!!!"); ok {
		t.Fatal("CursorCacheKey(bad cursor) = true, want false")
	}
}

func TestPageDigestMatchesSDKPagingDigest(t *testing.T) {
	t.Parallel()

	input := testPagingResult(sdk.ResultComplete, 2)
	got := PageDigest(input.Facts)
	want, err := paging.PageDigest(input.Facts)
	if err != nil {
		t.Fatalf("paging.PageDigest() error = %v", err)
	}
	if got != want {
		t.Fatalf("PageDigest() = %q, want SDK digest %q", got, want)
	}
}
