// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package grant enforces the core-issued producer grant at the emission edge
// of the Cloudflare collector.
package grant

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// ProducerID is the component identity from manifest.yaml metadata.id.
	ProducerID = "collector-cloudflare"
	// Version is the manifest producer version admitted at emission.
	Version = "0.1.0"
	// Scope matches spec.collectorKinds[0] in manifest.yaml.
	Scope = "cloudflare"
	// SchemaVersionV1 is the schema version every covered kind carries.
	SchemaVersionV1 = "1.0.0"
	// MaxLifetime bounds grant duration so non-expiring grants fail closed.
	MaxLifetime = 720 * time.Hour
)

var coveredKinds = []string{
	"cloudflare_zone",
	"cloudflare_dns_record",
	"cloudflare_waf_ruleset",
	"cloudflare_edge_rule",
	"cloudflare_zero_trust_tunnel",
	"cloudflare_access_app",
	"cloudflare_logpush_job",
	"cloudflare_collection_warning",
}

// CoveredKinds returns a copy of the exact allowed 8-kind Cloudflare set.
func CoveredKinds() []string {
	out := make([]string, len(coveredKinds))
	copy(out, coveredKinds)
	return out
}

// ErrDenied is returned (wrapped) on every fail-closed grant violation.
var ErrDenied = errors.New("cloudflare producer grant denied")

// KindGrant covers one core-owned fact kind at explicit schema versions.
type KindGrant struct {
	Kind           string
	SchemaVersions []string
}

// Grant is a core-issued producer grant evaluated when delivered.
type Grant struct {
	ProducerID string
	Version    string
	Scope      string
	Kinds      []KindGrant
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// IsZero reports whether no grant was delivered at all (host-side admission).
// A partially populated grant returns false and still fails closed in Check.
func (g Grant) IsZero() bool {
	return strings.TrimSpace(g.ProducerID) == "" &&
		strings.TrimSpace(g.Version) == "" &&
		strings.TrimSpace(g.Scope) == "" &&
		len(g.Kinds) == 0 &&
		g.IssuedAt.IsZero() &&
		g.ExpiresAt.IsZero()
}

// Check validates producer identity, version, scope, exact 8-kind coverage,
// non-zero/non-future issuance, non-expired expiry, and positive bounded lifetime.
func Check(g Grant, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(g.ProducerID) == "" {
		return fmt.Errorf("%w: no grant installed", ErrDenied)
	}
	if g.ProducerID != ProducerID {
		return fmt.Errorf("%w: producer %q is not %q", ErrDenied, g.ProducerID, ProducerID)
	}
	if g.Version != Version {
		return fmt.Errorf("%w: version %q does not match %q", ErrDenied, g.Version, Version)
	}
	if g.Scope != Scope {
		return fmt.Errorf("%w: scope %q does not match %q", ErrDenied, g.Scope, Scope)
	}
	if err := checkCoverage(g.Kinds); err != nil {
		return err
	}
	if g.IssuedAt.IsZero() {
		return fmt.Errorf("%w: grant issued_at is required", ErrDenied)
	}
	if g.IssuedAt.After(now) {
		return fmt.Errorf("%w: grant issued in the future", ErrDenied)
	}
	if g.ExpiresAt.IsZero() || !g.ExpiresAt.After(now) {
		return fmt.Errorf("%w: grant is expired or has no expiry", ErrDenied)
	}
	lifetime := g.ExpiresAt.Sub(g.IssuedAt)
	if lifetime <= 0 {
		return fmt.Errorf("%w: grant lifetime must be positive", ErrDenied)
	}
	if lifetime > MaxLifetime {
		return fmt.Errorf("%w: grant lifetime %s exceeds %s", ErrDenied, lifetime, MaxLifetime)
	}
	return nil
}

func checkCoverage(kinds []KindGrant) error {
	if len(kinds) != len(coveredKinds) {
		return fmt.Errorf("%w: grant covers %d kinds, want %d", ErrDenied, len(kinds), len(coveredKinds))
	}
	covered := make(map[string]string, len(kinds))
	for _, kind := range kinds {
		if _, dup := covered[kind.Kind]; dup {
			return fmt.Errorf("%w: duplicate grant kind %q", ErrDenied, kind.Kind)
		}
		covered[kind.Kind] = strings.Join(kind.SchemaVersions, ",")
	}
	for _, want := range coveredKinds {
		versions, ok := covered[want]
		if !ok {
			return fmt.Errorf("%w: grant does not cover kind %q", ErrDenied, want)
		}
		if versions != SchemaVersionV1 {
			return fmt.Errorf("%w: kind %q covers schemas %q, want %q", ErrDenied, want, versions, SchemaVersionV1)
		}
	}
	return nil
}
