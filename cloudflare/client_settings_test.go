// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestClientEnforcesPerPageCapAndBatchZoneSettings(t *testing.T) {
	t.Parallel()

	var batchSettingsCalls int
	var singleSettingCalls int
	var seenPerPage []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if raw := r.URL.Query().Get("per_page"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 || n > 50 {
				w.WriteHeader(http.StatusBadRequest)
				writeJSONResponse(t, w, map[string]any{
					"success": false,
					"errors":  []map[string]any{{"message": "query parameter error: per_page cannot be greater than 50"}},
				})
				return
			}
			seenPerPage = append(seenPerPage, n)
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

	// Default PerPage and oversized PerPage: 100 both clamp to DefaultPerPage (50).
	for _, cfgPerPage := range []int{0, 100} {
		batchSettingsCalls = 0
		singleSettingCalls = 0
		seenPerPage = nil

		client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", PerPage: cfgPerPage})
		if err != nil {
			t.Fatalf("NewClient(PerPage=%d) error = %v", cfgPerPage, err)
		}
		snap, err := client.CollectAccount(context.Background(), CollectAccountRequest{
			AccountID:    "acct-1",
			RedactionKey: testRedactionKey(t),
		})
		if err != nil {
			t.Fatalf("CollectAccount(PerPage=%d) error = %v, want success with per_page<=50", cfgPerPage, err)
		}
		if batchSettingsCalls != 1 || singleSettingCalls != 0 {
			t.Fatalf("PerPage=%d settings calls: batch=%d single=%d, want batch=1 single=0", cfgPerPage, batchSettingsCalls, singleSettingCalls)
		}
		if len(seenPerPage) == 0 {
			t.Fatalf("PerPage=%d expected paginated requests with per_page=50", cfgPerPage)
		}
		for _, n := range seenPerPage {
			if n != DefaultPerPage {
				t.Fatalf("PerPage=%d sent per_page=%d, want %d", cfgPerPage, n, DefaultPerPage)
			}
		}
		if len(snap.Zones) != 1 {
			t.Fatalf("PerPage=%d zones = %d, want 1", cfgPerPage, len(snap.Zones))
		}
		z := snap.Zones[0]
		if z.TLSMode == nil || *z.TLSMode != "full" || z.MinTLSVersion == nil || *z.MinTLSVersion != "1.2" || z.AlwaysUseHTTPS == nil || !*z.AlwaysUseHTTPS {
			t.Fatalf("PerPage=%d zone settings = (tls=%v, min=%v, https=%v), want (full, 1.2, true)", cfgPerPage, z.TLSMode, z.MinTLSVersion, z.AlwaysUseHTTPS)
		}
	}

	// HTTP 404 on /zones/{id}/settings degrades cleanly to a single warning without aborting the zone.
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-1"}}},
			})
		case "/zones/z-1/settings":
			w.WriteHeader(http.StatusNotFound)
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv404.Close()

	c404, err := NewClient(ClientConfig{BaseURL: srv404.URL, Token: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	snap404, err := c404.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount(settings 404) error = %v, want partial success", err)
	}
	if !snap404.Partial || len(snap404.Zones) != 1 || len(snap404.Warnings) != 1 {
		t.Fatalf("settings 404 snap = (partial=%v, zones=%d, warnings=%d), want (true, 1, 1)", snap404.Partial, len(snap404.Zones), len(snap404.Warnings))
	}
	if snap404.Warnings[0].WarningKind != "unsupported" || snap404.Warnings[0].HTTPStatus == nil || *snap404.Warnings[0].HTTPStatus != http.StatusNotFound {
		t.Fatalf("settings 404 warning = %+v, want unsupported/404", snap404.Warnings[0])
	}
}
