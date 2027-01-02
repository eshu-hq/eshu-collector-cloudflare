// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func runLiveStdioWithCache(t *testing.T, request sdkRequest, lookup func(string) (string, bool), cacheDir string) (stdioPagedResult, string) {
	t.Helper()
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := runWithCacheDir([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, lookup, cacheDir); err != nil {
		t.Fatalf("runWithCacheDir() error = %v\nstderr: %s", err, stderr.String())
	}
	decoder := json.NewDecoder(&stdout)
	decoder.DisallowUnknownFields()
	var decoded stdioPagedResult
	if err := decoder.Decode(&decoded); err != nil {
		t.Fatalf("decode stdio result: %v\nstdout: %s", err, stdout.String())
	}
	return decoded, stderr.String()
}

func newLiveCacheTestServer(t *testing.T, zonesCalls *atomic.Int32) *httptest.Server {
	t.Helper()
	dnsRecords := make([]map[string]any, 0, 12)
	for i := range 12 {
		dnsRecords = append(dnsRecords, map[string]any{
			"id": fmt.Sprintf("rec-%02d", i), "name": fmt.Sprintf("host-%02d.example.com", i),
			"type": "A", "content": "198.51.100.1", "proxied": true, "proxiable": true, "ttl": 1,
		})
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			zonesCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-cache"}}},
			})
		case "/zones/z-1/settings":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{{"id": "ssl", "value": "strict"}}})
		case "/zones/z-1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": dnsRecords})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		}
	}))
}

func testLiveCacheEnv(k string) (string, bool) {
	switch k {
	case cloudflareAuthEnv:
		return "cf-cache-test-token", true
	case redactionKeyEnv:
		return "cf-cache-test-redaction-key", true
	default:
		return "", false
	}
}

func TestLiveV1Alpha3PageCacheAvoidsRecollectionAndCleansUp(t *testing.T) {
	t.Parallel()

	var zonesCalls atomic.Int32
	srv := newLiveCacheTestServer(t, &zonesCalls)
	defer srv.Close()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleJSON := filepath.Join(cacheDir, "0000000000000000000000000000000000000000000000000000000000000000.json")
	staleTmp := filepath.Join(cacheDir, ".page-deadbeef01020304.tmp")
	expired := time.Now().Add(-2 * pageCacheTTL)
	for _, p := range []string{staleJSON, staleTmp} {
		if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, expired, expired); err != nil {
			t.Fatal(err)
		}
	}

	claim := demoClaim()
	claim.Scope = sdk.Scope{ID: "cloudflare:account:acct-cache", Kind: "cloudflare"}
	claim.GenerationID = "gen-cache-1"

	cfg := map[string]any{
		"account_id": "acct-cache",
		"base_url":   srv.URL,
		"source":     map[string]any{"redactionKeyEnv": redactionKeyEnv},
		"limits":     map[string]any{"maxPageBytes": 4096.0},
	}

	var reassembled []sdk.Fact
	cursor := ""
	pageCount := 0
	var finalStderr string
	for pageIdx := 0; ; pageIdx++ {
		req := sdkRequest{
			ProtocolVersion: collector.ProtocolVersionV1Alpha3,
			Claim:           claim,
			Config:          cfg,
		}
		if cursor != "" {
			req.Continuation = &collector.PageContinuation{Cursor: cursor}
		}
		res, stderr := runLiveStdioWithCache(t, req, testLiveCacheEnv, cacheDir)
		if res.Page == nil || res.Page.PageIndex != pageIdx {
			t.Fatalf("page %d envelope = %+v", pageIdx, res.Page)
		}
		if !claimsEqual(res.Claim, claim) {
			t.Fatalf("page %d returned claim mismatch: %+v vs %+v", pageIdx, res.Claim, claim)
		}
		reassembled = append(reassembled, res.Facts...)
		pageCount++
		if !res.Page.More {
			finalStderr = stderr
			break
		}
		cursor = res.Page.Cursor
	}
	if pageCount < 3 {
		t.Fatalf("pageCount = %d, want >= 3", pageCount)
	}
	if got := zonesCalls.Load(); got != 1 {
		t.Fatalf("zonesCalls = %d across %d pages, want 1", got, pageCount)
	}
	if len(reassembled) != 26 {
		t.Fatalf("reassembled = %d facts, want 26", len(reassembled))
	}
	if h := stderrHealth(t, finalStderr); h["last_digest"] == nil || h["last_digest"] == "" {
		t.Fatalf("final cached page omitted last_digest in health: %v", h)
	}
	for _, p := range []string{staleJSON, staleTmp} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("stale cache entry %s was not swept on Page 0: stat err=%v", filepath.Base(p), err)
		}
	}
	if entries, err := os.ReadDir(cacheDir); err != nil || len(entries) != 0 {
		t.Fatalf("cacheDir entries = %d (err=%v), want 0 after final page cleanup", len(entries), err)
	}
}

func TestLiveV1Alpha3PageCacheClaimMismatchRepopulationAndHardening(t *testing.T) {
	t.Parallel()

	var zonesCalls atomic.Int32
	srv := newLiveCacheTestServer(t, &zonesCalls)
	defer srv.Close()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	claim := demoClaim()
	claim.Scope = sdk.Scope{ID: "cloudflare:account:acct-cache", Kind: "cloudflare"}
	claim.GenerationID = "gen-cache-2"
	cfg := map[string]any{
		"account_id": "acct-cache",
		"base_url":   srv.URL,
		"source":     map[string]any{"redactionKeyEnv": redactionKeyEnv},
		"limits":     map[string]any{"maxPageBytes": 4096.0},
	}

	// Page 0 populates cache.
	page0, _ := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          cfg,
	}, testLiveCacheEnv, cacheDir)
	if page0.Page == nil || !page0.Page.More {
		t.Fatalf("expected multi-page result, got %+v", page0.Page)
	}

	// Resume with a different WorkItemID/FencingToken/Attempt/Deadline must NOT emit stale cached Claim.
	mutatedClaim := claim
	mutatedClaim.WorkItemID = "work-2"
	mutatedClaim.FencingToken = "2"
	mutatedClaim.Attempt = 2
	mutatedClaim.Deadline = claim.Deadline.Add(5 * time.Minute)
	page1Mut, _ := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           mutatedClaim,
		Config:          cfg,
		Continuation:    &collector.PageContinuation{Cursor: page0.Page.Cursor},
	}, testLiveCacheEnv, cacheDir)
	if !claimsEqual(page1Mut.Claim, mutatedClaim) {
		t.Fatalf("mutated resume emitted stale claim %+v, want %+v", page1Mut.Claim, mutatedClaim)
	}
	if got := zonesCalls.Load(); got != 2 {
		t.Fatalf("zonesCalls after claim mismatch = %d, want 2", got)
	}

	// Corrupt cache file -> Page 1 logs warning, falls back to re-collection, and REPOPULATES cache so Page 2 hits cache!
	key, ok := collector.CursorCacheKey(claim.Scope.ID, page0.Page.Cursor)
	if !ok {
		t.Fatal("CursorCacheKey returned false")
	}
	if err := os.WriteFile(filepath.Join(cacheDir, key+".json"), []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	page1Fallback, fallbackStderr := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          cfg,
		Continuation:    &collector.PageContinuation{Cursor: page0.Page.Cursor},
	}, testLiveCacheEnv, cacheDir)
	if page1Fallback.Page == nil || !page1Fallback.Page.More {
		t.Fatalf("expected page 1 with More=true, got %+v", page1Fallback.Page)
	}
	if !strings.Contains(fallbackStderr, `"cloudflare page cache operation failed"`) || !strings.Contains(fallbackStderr, `"decode_failed"`) {
		t.Fatalf("corrupt cache fallback missing structured warning log: %s", fallbackStderr)
	}
	if got := zonesCalls.Load(); got != 3 {
		t.Fatalf("zonesCalls after corrupt fallback = %d, want 3", got)
	}
	// Page 2 MUST hit the repopulated cache (zonesCalls stays 3!).
	page2, _ := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          cfg,
		Continuation:    &collector.PageContinuation{Cursor: page1Fallback.Page.Cursor},
	}, testLiveCacheEnv, cacheDir)
	if page2.Page == nil || page2.Page.PageIndex != 2 {
		t.Fatalf("page2 = %+v, want pageIndex=2", page2.Page)
	}
	if got := zonesCalls.Load(); got != 3 {
		t.Fatalf("zonesCalls after page 2 = %d, want 3 (Page 1 fallback must repopulate cache)", got)
	}

	// Non-resumable cached state (ResultTerminal with facts) must be rejected on load.
	var warnBuf bytes.Buffer
	warnLogger := slog.New(slog.NewJSONHandler(&warnBuf, nil))
	savePagedGeneration(context.Background(), cacheDir, key, sdk.Result{
		State: sdk.ResultTerminal,
		Facts: page0.Facts,
	}, "digest", time.Now().UTC(), warnLogger)
	if _, _, hit := loadPagedGeneration(context.Background(), cacheDir, key, warnLogger); hit {
		t.Fatal("loadPagedGeneration accepted non-resumable ResultTerminal entry")
	}

	// Insecure directory mode (0o755) and symlink directory must fail closed on save/load.
	base := t.TempDir()
	insecureDir := filepath.Join(base, "world-readable")
	if err := os.MkdirAll(insecureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if root, reason := openVerifiedCacheRoot(insecureDir, false); root != nil || reason != "insecure_dir_mode" {
		t.Fatalf("insecure dir = (%v, %q), want (nil, insecure_dir_mode)", root, reason)
	}
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(base, "symlink")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if root, reason := openVerifiedCacheRoot(symDir, false); root != nil || reason != "invalid_dir_type" {
		t.Fatalf("symlink dir = (%v, %q), want (nil, invalid_dir_type)", root, reason)
	}
	if _, ok := collector.CursorCacheKey("", page0.Page.Cursor); ok {
		t.Fatal("CursorCacheKey(empty scope) = true")
	}
	if _, ok := collector.CursorCacheKey(claim.Scope.ID, "not-valid-base64!!!"); ok {
		t.Fatal("CursorCacheKey(bad cursor) = true")
	}
	if isValidCacheKey("../etc/passwd") || isValidCacheKey("ZZZZ"+key[4:]) {
		t.Fatal("isValidCacheKey accepted invalid key")
	}
}
