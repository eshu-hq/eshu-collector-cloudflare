// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package grant

import (
	"errors"
	"testing"
	"time"
)

func validTestGrant() Grant {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	kinds := make([]KindGrant, 0, len(coveredKinds))
	for _, kind := range coveredKinds {
		kinds = append(kinds, KindGrant{Kind: kind, SchemaVersions: []string{SchemaVersionV1}})
	}
	return Grant{
		ProducerID: ProducerID,
		Version:    Version,
		Scope:      Scope,
		Kinds:      kinds,
		IssuedAt:   now,
		ExpiresAt:  now.Add(MaxLifetime),
	}
}

func TestCheckAcceptsValidGrant(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := Check(validTestGrant(), now); err != nil {
		t.Fatalf("Check(valid) error = %v, want nil", err)
	}
	if !(Grant{}).IsZero() {
		t.Fatal("empty Grant.IsZero() = false, want true")
	}
	if validTestGrant().IsZero() {
		t.Fatal("valid Grant.IsZero() = true, want false")
	}
}

func TestCheckFailsClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	valid := validTestGrant()

	tests := []struct {
		name   string
		mutate func(*Grant)
	}{
		{"zero grant denies", func(g *Grant) { *g = Grant{} }},
		{"wrong producer denies", func(g *Grant) { g.ProducerID = "collector-other" }},
		{"wrong version denies", func(g *Grant) { g.Version = "9.9.9" }},
		{"wrong scope denies", func(g *Grant) { g.Scope = "aws" }},
		{"missing kind denies", func(g *Grant) { g.Kinds = g.Kinds[:len(g.Kinds)-1] }},
		{"duplicate kind denies", func(g *Grant) { g.Kinds[len(g.Kinds)-1] = g.Kinds[0] }},
		{"extra kind denies", func(g *Grant) {
			g.Kinds = append(g.Kinds, KindGrant{Kind: "cloudflare_extra", SchemaVersions: []string{"1.0.0"}})
		}},
		{"wrong schema denies", func(g *Grant) { g.Kinds[1].SchemaVersions = []string{"2.0.0"} }},
		{"zero issued_at denies", func(g *Grant) { g.IssuedAt = time.Time{} }},
		{"future issued_at denies", func(g *Grant) { g.IssuedAt = now.Add(time.Hour) }},
		{"expired denies", func(g *Grant) { g.ExpiresAt = now.Add(-time.Second) }},
		{"exact now expiry denies", func(g *Grant) { g.ExpiresAt = now }},
		{"missing expiry denies", func(g *Grant) { g.ExpiresAt = time.Time{} }},
		{"non-positive lifetime denies", func(g *Grant) { g.ExpiresAt = g.IssuedAt }},
		{"overlong lifetime denies", func(g *Grant) { g.ExpiresAt = g.IssuedAt.Add(MaxLifetime + time.Second) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			candidate := valid
			candidate.Kinds = append([]KindGrant(nil), valid.Kinds...)
			tt.mutate(&candidate)
			err := Check(candidate, now)
			if err == nil {
				t.Fatalf("Check() = nil, want fail-closed denial for %s", tt.name)
			}
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("Check() error = %v, want ErrDenied", err)
			}
		})
	}
}

func TestCoveredKindsCopyCannotWeakenCheck(t *testing.T) {
	t.Parallel()

	mutated := CoveredKinds()
	mutated[0] = "cloudflare_other"
	mutated = append(mutated, "cloudflare_extra")
	if len(mutated) != len(coveredKinds)+1 {
		t.Fatalf("len(mutated) = %d, want %d", len(mutated), len(coveredKinds)+1)
	}
	if err := Check(validTestGrant(), time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("Check() after mutating copy = %v, want nil", err)
	}
	if got := CoveredKinds(); got[0] != "cloudflare_zone" || len(got) != 11 {
		t.Fatalf("CoveredKinds() = %q, want 11-kind set", got)
	}
}
