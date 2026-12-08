// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func TestClientCollectsZonesConcurrentlyAndDeterministically(t *testing.T) {
	t.Parallel()

	const zoneCount = 8
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var gateOnce atomic.Bool
	var gateEnabled atomic.Bool
	gate := make(chan struct{})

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
			if gateEnabled.Load() {
				if cur >= 2 && gateOnce.CompareAndSwap(false, true) {
					close(gate)
				}
				select {
				case <-gate:
				case <-r.Context().Done():
				}
			}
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
	gateEnabled.Store(true)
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
	if got := maxInFlight.Load(); got < 2 || got > 4 {
		t.Fatalf("maxInFlight = %d, want in [2, 4]", got)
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

func TestClientZoneConcurrencyPreservesFatalErrorOverSiblingCancel(t *testing.T) {
	t.Parallel()

	z0Entered := make(chan struct{})
	z0Canceled := make(chan struct{})
	zonesPayload := []map[string]any{
		{"id": "z-0", "name": "z0.example.com", "status": "active"},
		{"id": "z-1", "name": "z1.example.com", "status": "active"},
		{"id": "z-2", "name": "z2.example.com", "status": "active"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": zonesPayload})
		case "/zones/z-0/settings":
			close(z0Entered)
			<-r.Context().Done()
			close(z0Canceled)
		case "/zones/z-1/dns_records":
			<-z0Entered
			w.WriteHeader(http.StatusUnauthorized)
		default:
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-1", ZoneConcurrency: 3})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-1",
		RedactionKey: testRedactionKey(t),
	})
	if err == nil {
		t.Fatal("CollectAccount(fatal 401 on z-1) = nil, want error")
	}
	select {
	case <-z0Canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("z-0 sibling request did not observe context cancellation")
	}
	var httpErr transport.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized || httpErr.Operation != "list_dns_records" {
		t.Fatalf("err = %v, want HTTPError(401, list_dns_records) preserved over sibling cancel", err)
	}
	failure := classifyProviderError(err)
	if failure.FailureClass() != string(transport.FailureAuthDenied) || !failure.TerminalFailure() {
		t.Fatalf("classified = (%s, terminal=%v), want auth_denied/terminal", failure.FailureClass(), failure.TerminalFailure())
	}
}

type cancelOnZonesCloseDoer struct {
	inner  transport.HTTPDoer
	cancel context.CancelFunc
}

func (d cancelOnZonesCloseDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.inner.Do(req)
	if err != nil || req.URL.Path != "/zones" {
		return resp, err
	}
	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: d.cancel}
	return resp, nil
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

func TestClientCollectZonesReturnsParentContextCanceled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var zoneEndpointCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-0", "name": "z0.example.com", "status": "active"}},
			})
			return
		}
		zoneEndpointCalls.Add(1)
		writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:         srv.URL,
		Token:           "tok-1",
		HTTPClient:      cancelOnZonesCloseDoer{inner: srv.Client(), cancel: cancel},
		ZoneConcurrency: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := AccountSnapshot{AccountID: "acct-1"}
	err = client.collectZones(ctx, "acct-1", nil, testRedactionKey(t), &snap)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("collectZones(canceled parent ctx) = %v, want context.Canceled", err)
	}
	var httpErr transport.HTTPError
	if errors.As(err, &httpErr) {
		t.Fatalf("collectZones returned HTTPError %+v, want bare ctx.Err() after /zones succeeded", httpErr)
	}
	if got := zoneEndpointCalls.Load(); got != 0 {
		t.Fatalf("zoneEndpointCalls = %d, want 0 after parent ctx canceled before worker dispatch", got)
	}
}
