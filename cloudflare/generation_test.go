// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/factschema"
)

func testBoundary(observed time.Time) Boundary {
	return Boundary{
		CollectorInstanceID: "cf-primary",
		ScopeID:             "cloudflare:account:acct-1",
		GenerationID:        "gen-1",
		SourceSystem:        SourceSystem,
		SourceURI:           DefaultBaseURL,
		ObservedAt:          observed,
	}
}

func TestGenerationBuildsDeterministicSortedEnvelopes(t *testing.T) {
	t.Parallel()

	observed := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	snapA := AccountSnapshot{
		AccountID: "acct-1",
		Zones: []ZoneObservation{
			{AccountID: "acct-1", ZoneID: "z-2", ZoneName: "b.example.com", Status: "active"},
			{AccountID: "acct-1", ZoneID: "z-1", ZoneName: "a.example.com", Status: "active"},
		},
		DNSRecords: []DNSRecordObservation{
			{AccountID: "acct-1", ZoneID: "z-1", RecordID: "r-2", RecordName: "b.a.example.com", NormalizedRecordName: "b.a.example.com", RecordType: "A", Proxied: false},
			{AccountID: "acct-1", ZoneID: "z-1", RecordID: "r-1", RecordName: "a.a.example.com", NormalizedRecordName: "a.a.example.com", RecordType: "TXT", Proxied: false, TargetRedacted: true},
		},
		Warnings: []WarningObservation{
			{AccountID: "acct-1", WarningKind: "permission_denied", Outcome: "permission_hidden"},
		},
	}
	snapB := AccountSnapshot{
		AccountID: "acct-1",
		Zones:     []ZoneObservation{snapA.Zones[1], snapA.Zones[0]},
		DNSRecords: []DNSRecordObservation{
			snapA.DNSRecords[1], snapA.DNSRecords[0],
		},
		Warnings: snapA.Warnings,
	}

	build := func(s AccountSnapshot) ([]Envelope, string) {
		g, err := NewGeneration(testBoundary(observed))
		if err != nil {
			t.Fatalf("NewGeneration() error = %v", err)
		}
		if err := g.AddAccountSnapshot(s); err != nil {
			t.Fatalf("AddAccountSnapshot() error = %v", err)
		}
		envs, err := g.Build()
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		return envs, DigestEvidence(envs)
	}

	envsA, digA := build(snapA)
	envsB, digB := build(snapB)
	if digA == "" || digA != digB {
		t.Fatalf("digests = %q, %q, want equal non-empty", digA, digB)
	}
	if len(envsA) != len(envsB) || len(envsA) != 10 {
		t.Fatalf("envelope lengths = %d, %d, want 10", len(envsA), len(envsB))
	}
	for i := range envsA {
		if envsA[i].StableFactKey != envsB[i].StableFactKey {
			t.Fatalf("order mismatch at %d: %q vs %q", i, envsA[i].StableFactKey, envsB[i].StableFactKey)
		}
	}
	if envsA[0].FactKind != factschema.FactKindCloudDNSRecord || envsA[0].FactKind > envsA[len(envsA)-1].FactKind {
		t.Fatalf("envelopes not sorted by FactKind: first=%q last=%q", envsA[0].FactKind, envsA[len(envsA)-1].FactKind)
	}
	if DigestEvidence(nil) != "" {
		t.Fatal("DigestEvidence(nil) != empty")
	}
}

func TestGenerationTrackerFencingAndValidation(t *testing.T) {
	t.Parallel()

	tracker := NewGenerationTracker()
	if err := tracker.Accept("scope-1", "gen-1", 5); err != nil {
		t.Fatalf("Accept(5) error = %v", err)
	}
	if err := tracker.Accept("scope-1", "gen-1", 5); err != nil {
		t.Fatalf("Accept(5 idempotent) error = %v", err)
	}
	if err := tracker.Accept("scope-1", "gen-0", 4); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("Accept(4) = %v, want ErrStaleGeneration", err)
	}
	if err := tracker.Accept("scope-1", "gen-2", 6); err != nil {
		t.Fatalf("Accept(6) error = %v", err)
	}
	tok, ok := tracker.Current("scope-1")
	if !ok || tok != 6 {
		t.Fatalf("Current() = (%d, %v), want (6, true)", tok, ok)
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_ = tracker.Accept("scope-concurrent", "gen", int64(n+1))
		}(i)
	}
	wg.Wait()

	if _, err := NewGeneration(Boundary{}); err == nil {
		t.Fatal("NewGeneration(empty boundary) = nil, want error")
	}
}
