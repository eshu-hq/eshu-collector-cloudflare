// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientCollectsZonesConcurrentlyAndDeterministically(t *testing.T) {
	t.Parallel()

	const zoneCount = 8
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	zonesPayload := make([]map[string]any, 0, zoneCount)
	for i := range zoneCount {
		zonesPayload = append(zonesPayload, map[string]any{
			"id":      fmt.Sprintf("z-%02d", i),
			"name":    fmt.Sprintf("zone-%02d.example.com", i),
			"status":  "active",
			"account": map[string]any{"id": "acct-1", "name": "Acme"},
		})
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			writeJSONResponse(t, w, map[string]any{"success": true, "result": zonesPayload})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/settings") {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inFlight.Add(-1)
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "ssl", "value": "strict"}},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/dns_records") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
			zid := parts[1]
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "rec-" + zid, "name": "www." + zid + ".example.com", "type": "A",
					"content": "198.51.100.1", "proxied": true, "proxiable": true, "ttl": 1,
				}},
			})
			return
		}
		writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
	}))
	defer srv.Close()

	key := testRedactionKey(t)
	seqClient, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", ZoneConcurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	seqSnap, err := seqClient.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: key,
	})
	if err != nil {
		t.Fatalf("sequential CollectAccount() error = %v", err)
	}

	maxInFlight.Store(0)
	parClient, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", ZoneConcurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	parSnap, err := parClient.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: key,
	})
	if err != nil {
		t.Fatalf("parallel CollectAccount() error = %v", err)
	}
	if got := maxInFlight.Load(); got < 2 {
		t.Fatalf("maxInFlight = %d, want >= 2 concurrent zone workers", got)
	}
	seqSnap.ObservedAt = time.Time{}
	parSnap.ObservedAt = time.Time{}
	if !reflect.DeepEqual(seqSnap, parSnap) {
		t.Fatalf("parallel snapshot differs from sequential snapshot:\nseq=%+v\npar=%+v", seqSnap, parSnap)
	}

	// Oversized ZoneConcurrency clamps to MaxZoneConcurrency.
	clamped, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", ZoneConcurrency: 999})
	if err != nil {
		t.Fatal(err)
	}
	if clamped.zoneConcurrency != MaxZoneConcurrency {
		t.Fatalf("clamped zoneConcurrency = %d, want %d", clamped.zoneConcurrency, MaxZoneConcurrency)
	}
}

func TestClientZoneConcurrencyCancelsOnFatalError(t *testing.T) {
	t.Parallel()

	zonesPayload := []map[string]any{
		{"id": "z-0", "name": "z0.example.com", "status": "active"},
		{"id": "z-1", "name": "z1.example.com", "status": "active"},
		{"id": "z-2", "name": "z2.example.com", "status": "active"},
		{"id": "z-3", "name": "z3.example.com", "status": "active"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": zonesPayload})
		case "/zones/z-1/dns_records":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", ZoneConcurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	}); err == nil {
		t.Fatal("CollectAccount(fatal 500 on z-1) = nil, want error")
	}
}
