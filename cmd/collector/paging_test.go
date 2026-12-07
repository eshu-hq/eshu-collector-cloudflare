// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

type stdioPagedResult struct {
	sdk.Result
	Page *collector.ResultPage `json:"page,omitempty"`
}

func stdioFixtureConfig(extra map[string]any) map[string]any {
	cfg := map[string]any{
		"source": map[string]any{"input": "../../testdata/complete.json"},
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func runStdio(t *testing.T, request sdkRequest) (stdioPagedResult, string) {
	t.Helper()
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil); err != nil {
		t.Fatalf("run(--sdk-stdio) error = %v\nstderr: %s", err, stderr.String())
	}
	decoder := json.NewDecoder(&stdout)
	decoder.DisallowUnknownFields()
	var decoded stdioPagedResult
	if err := decoder.Decode(&decoded); err != nil {
		t.Fatalf("decode stdio result: %v\nstdout: %s", err, stdout.String())
	}
	return decoded, stderr.String()
}

func TestStdioV1Alpha1PassthroughAndUnchanged(t *testing.T) {
	t.Parallel()

	claim := demoClaim()
	decoded, stderr := runStdio(t, sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Config:          stdioFixtureConfig(nil),
	})
	if decoded.Page != nil {
		t.Fatalf("v1alpha1 page = %+v, want nil", decoded.Page)
	}
	if decoded.ProtocolVersion != sdk.ProtocolVersionV1Alpha1 || len(decoded.Facts) != 12 {
		t.Fatalf("v1alpha1 = (%s, facts=%d)", decoded.ProtocolVersion, len(decoded.Facts))
	}
	digest, _ := stderrHealth(t, stderr)["last_digest"].(string)

	// Re-run with previousDigest -> ResultUnchanged.
	uRes, _ := runStdio(t, sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Config:          stdioFixtureConfig(map[string]any{"freshness": map[string]any{"previousDigest": digest}}),
	})
	if uRes.State != sdk.ResultUnchanged || len(uRes.Facts) != 0 || uRes.Page != nil {
		t.Fatalf("v1alpha1 unchanged = %+v", uRes)
	}
}

func TestStdioV1Alpha3SinglePageAndMultiPageReassembly(t *testing.T) {
	t.Parallel()

	claim := demoClaim()
	first, _ := runStdio(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          stdioFixtureConfig(nil),
	})
	if first.Page == nil || first.Page.More || first.Page.Cursor != "" || first.Page.TotalFacts != len(first.Facts) {
		t.Fatalf("single page = %+v, facts=%d", first.Page, len(first.Facts))
	}

	maxSingle := 0
	totalBytes := 0
	for _, fact := range first.Facts {
		sz, err := collector.FactWireBytes(fact)
		if err != nil {
			t.Fatal(err)
		}
		totalBytes += sz
		if sz > maxSingle {
			maxSingle = sz
		}
	}
	bound := float64(maxSingle + (totalBytes-maxSingle)/2)

	var reassembled []sdk.Fact
	cursor := ""
	pinnedGen := first.Generation
	for pageIdx := 0; ; pageIdx++ {
		req := sdkRequest{
			ProtocolVersion: collector.ProtocolVersionV1Alpha3,
			Claim:           claim,
			Config:          stdioFixtureConfig(map[string]any{"limits": map[string]any{"maxPageBytes": bound}}),
		}
		if cursor != "" {
			req.Continuation = &collector.PageContinuation{Cursor: cursor}
		}
		pageRes, stderr := runStdio(t, req)
		if pageIdx == 0 {
			pinnedGen = pageRes.Generation
		} else if !pageRes.Generation.ObservedAt.Equal(pinnedGen.ObservedAt) || pageRes.Generation.ID != pinnedGen.ID {
			t.Fatalf("resumed generation drifted: %+v vs %+v", pageRes.Generation, pinnedGen)
		}
		if pageRes.Page == nil || pageRes.Page.PageIndex != pageIdx || pageRes.Page.TotalFacts != len(first.Facts) {
			t.Fatalf("page %d envelope = %+v", pageIdx, pageRes.Page)
		}
		reassembled = append(reassembled, pageRes.Facts...)
		if !pageRes.Page.More {
			h := stderrHealth(t, stderr)
			if h["last_digest"] == nil || h["last_digest"] == "" {
				t.Fatalf("final page did not record last_digest in health: %v", h)
			}
			break
		}
		cursor = pageRes.Page.Cursor
	}
	if len(reassembled) != len(first.Facts) {
		t.Fatalf("reassembled %d facts, want %d", len(reassembled), len(first.Facts))
	}
	for i := range first.Facts {
		if reassembled[i].StableKey != first.Facts[i].StableKey {
			t.Fatalf("fact %d mismatch: %q vs %q", i, reassembled[i].StableKey, first.Facts[i].StableKey)
		}
	}
}

func TestStdioRejectsBadProtocolCursorAndOversizeFact(t *testing.T) {
	t.Parallel()

	badCases := []struct {
		name string
		req  sdkRequest
	}{
		{
			name: "unknown protocol",
			req: sdkRequest{
				ProtocolVersion: "collector-sdk/v9alpha9",
				Claim:           demoClaim(),
				Config:          stdioFixtureConfig(nil),
			},
		},
		{
			name: "cursor on v1alpha1",
			req: sdkRequest{
				ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
				Claim:           demoClaim(),
				Config:          stdioFixtureConfig(nil),
				Continuation:    &collector.PageContinuation{Cursor: "bogus"},
			},
		},
		{
			name: "garbage cursor on v1alpha3",
			req: sdkRequest{
				ProtocolVersion: collector.ProtocolVersionV1Alpha3,
				Claim:           demoClaim(),
				Config:          stdioFixtureConfig(nil),
				Continuation:    &collector.PageContinuation{Cursor: "!!!bad"},
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdin bytes.Buffer
			_ = json.NewEncoder(&stdin).Encode(tc.req)
			var stdout, stderr bytes.Buffer
			if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil); err == nil {
				t.Fatalf("%s: run() = nil, want error", tc.name)
			}
		})
	}

	// Oversize fact emits ResultTerminal with page-budget-exceeded.
	oversizeRes, _ := runStdio(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config:          stdioFixtureConfig(map[string]any{"limits": map[string]any{"maxPageBytes": 1.0}}),
	})
	if oversizeRes.State != sdk.ResultTerminal || oversizeRes.Page != nil {
		t.Fatalf("oversize = (%s, %+v), want terminal/nil", oversizeRes.State, oversizeRes.Page)
	}
	if len(oversizeRes.Statuses) == 0 || !strings.Contains(oversizeRes.Statuses[0].FailureClass, collector.FailureClassPageBudgetExceeded) {
		t.Fatalf("oversize statuses = %+v", oversizeRes.Statuses)
	}
}

func TestStdioCompactJSONAndPageWireSizeBound(t *testing.T) {
	t.Parallel()

	claim := demoClaim()
	first, _ := runStdio(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          stdioFixtureConfig(nil),
	})
	maxSingle := 0
	totalBytes := 0
	for _, fact := range first.Facts {
		sz, err := collector.FactWireBytes(fact)
		if err != nil {
			t.Fatal(err)
		}
		totalBytes += sz
		if sz > maxSingle {
			maxSingle = sz
		}
	}
	maxPageBytes := int64(maxSingle + (totalBytes-maxSingle)/2)
	maxWireAllowed := maxPageBytes + collector.PageEnvelopeHeadroomBytes

	cursor := ""
	pagesChecked := 0
	for {
		req := sdkRequest{
			ProtocolVersion: collector.ProtocolVersionV1Alpha3,
			Claim:           claim,
			Config:          stdioFixtureConfig(map[string]any{"limits": map[string]any{"maxPageBytes": float64(maxPageBytes)}}),
		}
		if cursor != "" {
			req.Continuation = &collector.PageContinuation{Cursor: cursor}
		}
		var stdin, stdout, stderr bytes.Buffer
		if err := json.NewEncoder(&stdin).Encode(req); err != nil {
			t.Fatalf("Encode(req) error = %v", err)
		}
		if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil); err != nil {
			t.Fatalf("run(--sdk-stdio) page %d error = %v\nstderr=%s", pagesChecked, err, stderr.String())
		}
		raw := stdout.Bytes()
		if int64(len(raw)) > maxWireAllowed {
			t.Fatalf("page %d encoded stdout %d bytes exceeds bound %d", pagesChecked, len(raw), maxWireAllowed)
		}
		trimmed := bytes.TrimSuffix(raw, []byte("\n"))
		if bytes.Contains(trimmed, []byte("\n")) || bytes.Contains(trimmed, []byte("\n  ")) {
			t.Fatalf("page %d stdout contains pretty-print indentation/newlines (len=%d)", pagesChecked, len(raw))
		}
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, trimmed); err != nil {
			t.Fatalf("json.Compact page %d error = %v", pagesChecked, err)
		}
		if !bytes.Equal(trimmed, compacted.Bytes()) {
			t.Fatalf("page %d stdout is not compact JSON (got %d bytes, compact %d bytes)", pagesChecked, len(trimmed), compacted.Len())
		}
		var decoded stdioPagedResult
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode page %d error = %v", pagesChecked, err)
		}
		pagesChecked++
		if decoded.Page == nil || !decoded.Page.More {
			break
		}
		cursor = decoded.Page.Cursor
	}
	if pagesChecked < 2 {
		t.Fatalf("expected multi-page stream, checked %d page(s)", pagesChecked)
	}

	// Non-stdio file mode still emits human-readable indented JSON.
	var fileOut, fileErr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json"}, strings.NewReader(""), &fileOut, &fileErr, nil); err != nil {
		t.Fatalf("run(file mode) error = %v", err)
	}
	if !bytes.Contains(fileOut.Bytes(), []byte("\n  \"")) {
		t.Fatalf("file-fixture mode lost pretty-print indentation")
	}
}
