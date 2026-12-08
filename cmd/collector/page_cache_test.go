// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestLiveV1Alpha3PageCacheAvoidsRecollectionAndCleansUp(t *testing.T) {
	t.Parallel()

	var zonesCalls atomic.Int32
	dnsRecords := make([]map[string]any, 0, 12)
	for i := range 12 {
		dnsRecords = append(dnsRecords, map[string]any{
			"id": fmt.Sprintf("rec-%02d", i), "name": fmt.Sprintf("host-%02d.example.com", i),
			"type": "A", "content": "198.51.100.1", "proxied": true, "proxiable": true, "ttl": 1,
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer srv.Close()

	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-cache-test-token", true
		case redactionKeyEnv:
			return "cf-cache-test-redaction-key", true
		default:
			return "", false
		}
	}

	cacheDir := t.TempDir()
	// Pre-seed a stale cache entry to verify TTL sweep removes expired files on Page 0.
	stalePath := filepath.Join(cacheDir, "0000000000000000000000000000000000000000000000000000000000000000.json")
	if err := os.WriteFile(stalePath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-2 * pageCacheTTL)
	if err := os.Chtimes(stalePath, expired, expired); err != nil {
		t.Fatal(err)
	}

	claim := demoClaim()
	claim.Scope = sdk.Scope{ID: "cloudflare:account:acct-cache", Kind: "cloudflare"}
	claim.GenerationID = "gen-cache-1"

	// Force multiple pages (each DNS fact is ~1.1 KiB, so 4096 bytes yields ~4 pages).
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
		res, stderr := runLiveStdioWithCache(t, req, liveEnv, cacheDir)
		if res.Page == nil || res.Page.PageIndex != pageIdx {
			t.Fatalf("page %d envelope = %+v", pageIdx, res.Page)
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
		t.Fatalf("pageCount = %d, want >= 3 to test multi-page resume cache", pageCount)
	}
	if got := zonesCalls.Load(); got != 1 {
		t.Fatalf("zonesCalls = %d across %d pages, want 1 (pages 1..N must serve from cache)", got, pageCount)
	}
	if len(reassembled) != 13 {
		t.Fatalf("reassembled = %d facts, want 13 (1 zone + 12 DNS records)", len(reassembled))
	}
	h := stderrHealth(t, finalStderr)
	if h["last_digest"] == nil || h["last_digest"] == "" {
		t.Fatalf("final cached page omitted last_digest in health: %v", h)
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("stale cache file was not swept on Page 0: stat err=%v", err)
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cacheDir still has %d entries after final page cleanup, want 0", len(entries))
	}

	// Verify cache-miss and corrupt-cache fallback transparently re-collects without error.
	zonesCalls.Store(0)
	page0, _ := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          cfg,
	}, liveEnv, cacheDir)
	if page0.Page == nil || !page0.Page.More {
		t.Fatalf("expected multi-page result, got %+v", page0.Page)
	}
	key, ok := collector.CursorCacheKey(claim.Scope.ID, page0.Page.Cursor)
	if !ok {
		t.Fatal("CursorCacheKey returned false")
	}
	if err := os.WriteFile(filepath.Join(cacheDir, key+".json"), []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	page1, _ := runLiveStdioWithCache(t, sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Config:          cfg,
		Continuation:    &collector.PageContinuation{Cursor: page0.Page.Cursor},
	}, liveEnv, cacheDir)
	if page1.Page == nil || page1.Page.PageIndex != 1 {
		t.Fatalf("corrupt cache fallback page1 = %+v, want pageIndex=1", page1.Page)
	}
	if got := zonesCalls.Load(); got != 2 {
		t.Fatalf("zonesCalls after corrupt-cache fallback = %d, want 2", got)
	}

	// CursorCacheKey rejects empty scope and malformed cursors; isValidCacheKey rejects bad keys.
	if _, ok := collector.CursorCacheKey("", page0.Page.Cursor); ok {
		t.Fatal("CursorCacheKey(empty scope) = true, want false")
	}
	if _, ok := collector.CursorCacheKey(claim.Scope.ID, "not-valid-base64!!!"); ok {
		t.Fatal("CursorCacheKey(bad cursor) = true, want false")
	}
	if isValidCacheKey("../etc/passwd") || isValidCacheKey("ZZZZ"+key[4:]) {
		t.Fatal("isValidCacheKey accepted invalid key")
	}
}
