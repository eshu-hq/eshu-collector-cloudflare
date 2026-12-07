// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// ProtocolVersionV1Alpha3 is the paged collector extension wire contract.
const ProtocolVersionV1Alpha3 = sdk.ProtocolVersionV1Alpha3

// FailureClassPageBudgetExceeded marks a fact exceeding MaxPageBytes.
const FailureClassPageBudgetExceeded = "page-budget-exceeded"

const pageCursorVersion = 2

const (
	// DefaultStdoutLimitBytes mirrors the host process runner's default 4 MiB stdout cap.
	DefaultStdoutLimitBytes = int64(4 * 1024 * 1024)
	// PageEnvelopeHeadroomBytes reserves space for claim, generation, page, and statuses.
	PageEnvelopeHeadroomBytes = int64(64 * 1024)
	// DefaultMaxPageBytes is DefaultStdoutLimitBytes minus PageEnvelopeHeadroomBytes.
	DefaultMaxPageBytes = DefaultStdoutLimitBytes - PageEnvelopeHeadroomBytes
	// DefaultMaxResultPages mirrors the Eshu extension host's v1alpha3 per-claim
	// page reassembly cap (internal/collector/extensionhost.DefaultMaxResultPages).
	DefaultMaxResultPages = 64
)

// ResultPage aliases the SDK v1alpha3 page continuation metadata.
type ResultPage = sdk.ResultPage

// PageContinuation aliases the SDK v1alpha3 request resume cursor.
type PageContinuation = sdk.PageContinuation

// PagedResult carries an SDK Result alongside its top-level ResultPage envelope
// matching extensionhost's pagedWireResult decoder.
type PagedResult struct {
	sdk.Result
	Page *ResultPage `json:"page,omitempty"`
}

// PageBoundForStdout derives the per-page byte bound from the host stdout limit.
func PageBoundForStdout(stdoutLimitBytes int64) (int64, error) {
	return sdk.PageBoundForStdout(stdoutLimitBytes)
}

// FactWireBytes returns the exact JSON wire size of one SDK fact.
func FactWireBytes(fact sdk.Fact) (int, error) {
	return sdk.FactWireBytes(fact)
}

// SplitFacts partitions facts into pages bounded by maxPageBytes.
func SplitFacts(facts []sdk.Fact, maxPageBytes int64) ([][]sdk.Fact, error) {
	return sdk.SplitFacts(facts, maxPageBytes)
}

// PageDigest computes the order-independent hash of a fact stream's
// (kind, stable_key, payload) set so payload drift between page calls fails closed.
func PageDigest(facts []sdk.Fact) string {
	parts := make([]string, 0, len(facts))
	for _, fact := range facts {
		raw, err := json.Marshal(fact.Payload)
		payload := string(raw)
		if err != nil {
			payload = fmt.Sprintf("marshal-error:%v", err)
		}
		parts = append(parts, fact.Kind+"\x00"+fact.StableKey+"\x00"+payload)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x01")))
	return hex.EncodeToString(sum[:])
}

// canonicalFactOrder orders facts deterministically by kind, stable key, then wire JSON.
func canonicalFactOrder(facts []sdk.Fact) []sdk.Fact {
	type keyed struct {
		fact sdk.Fact
		key  string
		wire string
	}
	ordered := make([]keyed, 0, len(facts))
	for _, fact := range facts {
		raw, err := json.Marshal(fact)
		wire := ""
		if err == nil {
			wire = string(raw)
		}
		ordered = append(ordered, keyed{
			fact: fact,
			key:  fact.Kind + "\x00" + fact.StableKey,
			wire: wire,
		})
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].key != ordered[j].key {
			return ordered[i].key < ordered[j].key
		}
		return ordered[i].wire < ordered[j].wire
	})
	sorted := make([]sdk.Fact, 0, len(facts))
	for _, item := range ordered {
		sorted = append(sorted, item.fact)
	}
	return sorted
}

func countPagedFacts(pages [][]sdk.Fact) int {
	total := 0
	for _, page := range pages {
		total += len(page)
	}
	return total
}

// ClampMaxPageBytes bounds maxPageBytes to the host-safe DefaultMaxPageBytes
// ceiling (DefaultStdoutLimitBytes minus PageEnvelopeHeadroomBytes).
func ClampMaxPageBytes(maxPageBytes int64) int64 {
	if maxPageBytes > 0 {
		if maxPageBytes > DefaultMaxPageBytes {
			return DefaultMaxPageBytes
		}
		return maxPageBytes
	}
	return DefaultMaxPageBytes
}

// PaginateResult selects one page for collector-sdk/v1alpha3 requests or returns
// the single-shot result unchanged for collector-sdk/v1alpha1 requests.
func PaginateResult(result sdk.Result, protocol string, continuation *PageContinuation, maxPageBytes int64) (sdk.Result, *ResultPage, error) {
	if strings.TrimSpace(protocol) != ProtocolVersionV1Alpha3 {
		if continuation != nil && strings.TrimSpace(continuation.Cursor) != "" {
			return sdk.Result{}, nil, fmt.Errorf("continuation requires protocol %q", ProtocolVersionV1Alpha3)
		}
		return result, nil, nil
	}
	result.ProtocolVersion = ProtocolVersionV1Alpha3
	result.Page = nil
	if result.State != sdk.ResultComplete && result.State != sdk.ResultPartial {
		if continuation != nil && strings.TrimSpace(continuation.Cursor) != "" {
			return sdk.Result{}, nil, fmt.Errorf("cannot resume %s result", result.State)
		}
		return result, nil, nil
	}
	if len(result.Facts) == 0 {
		if continuation != nil && strings.TrimSpace(continuation.Cursor) != "" {
			return sdk.Result{}, nil, fmt.Errorf("page cursor binds facts, re-collection produced 0: source moved, retry the claim")
		}
		return result, nil, nil
	}
	result.Facts = canonicalFactOrder(result.Facts)
	bound := ClampMaxPageBytes(maxPageBytes)
	if continuation != nil {
		return emitResumePage(result, continuation, bound)
	}
	pages, err := SplitFacts(result.Facts, bound)
	if err != nil {
		return pageBudgetExceeded(result), nil, nil
	}
	if len(pages) > DefaultMaxResultPages {
		return pageBudgetExceeded(result), nil, nil
	}
	if paged := countPagedFacts(pages); paged != len(result.Facts) {
		return sdk.Result{}, nil, fmt.Errorf("paging split holds %d facts, want %d", paged, len(result.Facts))
	}
	return emitFirstPage(result, pages)
}

func emitFirstPage(result sdk.Result, pages [][]sdk.Fact) (sdk.Result, *ResultPage, error) {
	total := len(result.Facts)
	if len(pages) == 1 {
		result.Facts = pages[0]
		return result, &ResultPage{PageIndex: 0, TotalFacts: total}, nil
	}
	digest := PageDigest(result.Facts)
	sizes := make([]int, 0, len(pages))
	for _, page := range pages {
		sizes = append(sizes, len(page))
	}
	cursor, err := encodePageCursor(pageCursor{
		Version:         pageCursorVersion,
		NextPage:        1,
		TotalFacts:      total,
		GenerationID:    result.Generation.ID,
		ObservedAtNanos: result.Generation.ObservedAt.UTC().UnixNano(),
		FreshnessHint:   result.Generation.FreshnessHint,
		TrustedDeletion: result.Generation.TrustedDeletion,
		Digest:          digest,
		PageSizes:       sizes,
	})
	if err != nil {
		return sdk.Result{}, nil, err
	}
	result.Facts = pages[0]
	result.Statuses = pageStatuses(result.State, result.Facts, result.Statuses)
	return result, &ResultPage{Cursor: cursor, More: true, PageIndex: 0, TotalFacts: total}, nil
}

func emitResumePage(result sdk.Result, continuation *PageContinuation, maxPageBytes int64) (sdk.Result, *ResultPage, error) {
	cursor, err := decodePageCursor(continuation.Cursor)
	if err != nil {
		return sdk.Result{}, nil, err
	}
	if cursor.GenerationID != result.Generation.ID {
		return sdk.Result{}, nil, fmt.Errorf("page cursor binds generation %q, got %q", cursor.GenerationID, result.Generation.ID)
	}
	if cursor.TotalFacts != len(result.Facts) || PageDigest(result.Facts) != cursor.Digest {
		return sdk.Result{}, nil, fmt.Errorf(
			"page cursor binds %d facts, re-collection produced %d: source moved, retry the claim",
			cursor.TotalFacts, len(result.Facts),
		)
	}
	pinned := 0
	for _, size := range cursor.PageSizes {
		if size <= 0 {
			return sdk.Result{}, nil, fmt.Errorf("page cursor pins an empty page: source moved, retry the claim")
		}
		pinned += size
	}
	if len(cursor.PageSizes) == 0 || len(cursor.PageSizes) > DefaultMaxResultPages || pinned != cursor.TotalFacts {
		return sdk.Result{}, nil, fmt.Errorf("page cursor pins %d facts across %d pages (max %d), want %d", pinned, len(cursor.PageSizes), DefaultMaxResultPages, cursor.TotalFacts)
	}
	if cursor.NextPage >= len(cursor.PageSizes) {
		return sdk.Result{}, nil, fmt.Errorf("page cursor resumes at page %d of %d: source moved, retry the claim", cursor.NextPage, len(cursor.PageSizes))
	}
	pinnedAt := time.Unix(0, cursor.ObservedAtNanos).UTC()
	result.Generation = sdk.Generation{
		ID:              cursor.GenerationID,
		ObservedAt:      pinnedAt,
		FreshnessHint:   cursor.FreshnessHint,
		TrustedDeletion: cursor.TrustedDeletion,
	}
	index := cursor.NextPage
	offset := 0
	for _, size := range cursor.PageSizes[:index] {
		offset += size
	}
	pageSlice := result.Facts[offset : offset+cursor.PageSizes[index]]
	emitted := make([]sdk.Fact, len(pageSlice))
	for i, fact := range pageSlice {
		fact.ObservedAt = pinnedAt
		emitted[i] = fact
	}
	result.Facts = emitted
	var pageBytes int64
	for _, fact := range result.Facts {
		size, err := FactWireBytes(fact)
		if err != nil {
			return sdk.Result{}, nil, err
		}
		pageBytes += int64(size)
	}
	if pageBytes > maxPageBytes {
		return sdk.Result{}, nil, fmt.Errorf("page %d re-collected at %d bytes above page bound %d, retry the claim", index, pageBytes, maxPageBytes)
	}
	result.Statuses = pageStatuses(result.State, result.Facts, result.Statuses)
	if index == len(cursor.PageSizes)-1 {
		return result, &ResultPage{PageIndex: index, TotalFacts: cursor.TotalFacts}, nil
	}
	next, err := encodePageCursor(pageCursor{
		Version:         pageCursorVersion,
		NextPage:        index + 1,
		TotalFacts:      cursor.TotalFacts,
		GenerationID:    cursor.GenerationID,
		ObservedAtNanos: cursor.ObservedAtNanos,
		FreshnessHint:   cursor.FreshnessHint,
		TrustedDeletion: cursor.TrustedDeletion,
		Digest:          cursor.Digest,
		PageSizes:       cursor.PageSizes,
	})
	if err != nil {
		return sdk.Result{}, nil, err
	}
	return result, &ResultPage{Cursor: next, More: true, PageIndex: index, TotalFacts: cursor.TotalFacts}, nil
}

// pageStatuses keeps every emitted page standalone-valid under sdk.Validator:
// ResultPartial carries a warning status on every page, and ResultComplete
// carries per-page fact counts so host aggregation sums accurately.
func pageStatuses(state sdk.ResultState, facts []sdk.Fact, existing []sdk.Status) []sdk.Status {
	latency := 0
	for _, st := range existing {
		if st.SourceLatencyMS > latency {
			latency = st.SourceLatencyMS
		}
	}
	if state == sdk.ResultPartial {
		warnings := 0
		for _, f := range facts {
			if f.Kind == "cloudflare_collection_warning" {
				warnings++
			}
		}
		return []sdk.Status{{
			Class:           sdk.StatusWarning,
			Partial:         true,
			WarningCount:    warnings,
			FactCount:       len(facts),
			SourceLatencyMS: latency,
		}}
	}
	if len(existing) == 0 {
		return nil
	}
	return []sdk.Status{{
		Class:           sdk.StatusComplete,
		FactCount:       len(facts),
		SourceLatencyMS: latency,
	}}
}

func pageBudgetExceeded(result sdk.Result) sdk.Result {
	return sdk.Result{
		ProtocolVersion: ProtocolVersionV1Alpha3,
		State:           sdk.ResultTerminal,
		Claim:           result.Claim,
		Generation:      result.Generation,
		Statuses: []sdk.Status{{
			Class:        sdk.StatusFailure,
			FailureClass: FailureClassPageBudgetExceeded,
		}},
	}
}
