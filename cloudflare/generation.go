// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// ErrStaleGeneration reports that a generation was rejected because a strictly
// newer fencing token already owns the scope.
var ErrStaleGeneration = errors.New("cloudflare generation rejected by newer fencing token")

// Boundary binds one generation's emitted envelopes to the host claim identity.
type Boundary struct {
	CollectorInstanceID string
	ScopeID             string
	GenerationID        string
	SourceSystem        string
	SourceURI           string
	ObservedAt          time.Time
}

// Envelope is the pre-wire Cloudflare fact envelope built by Generation.
type Envelope struct {
	FactKind         string
	SchemaVersion    string
	StableFactKey    string
	SourceConfidence sdk.SourceConfidence
	ObservedAt       time.Time
	SourceRef        sdk.SourceRef
	Payload          map[string]any
	Redactions       []sdk.Redaction
}

// ToSDKFact converts an internal Envelope into a collector SDK Fact.
func (e Envelope) ToSDKFact() sdk.Fact {
	return sdk.Fact{
		Kind:             e.FactKind,
		SchemaVersion:    e.SchemaVersion,
		StableKey:        e.StableFactKey,
		SourceConfidence: e.SourceConfidence,
		ObservedAt:       e.ObservedAt,
		SourceRef:        e.SourceRef,
		Payload:          e.Payload,
		Redactions:       append([]sdk.Redaction(nil), e.Redactions...),
	}
}

// Generation accumulates sanitized Cloudflare account observations for one claim
// and materializes a deterministic, sorted slice of typed fact envelopes.
type Generation struct {
	boundary    Boundary
	zones       map[string]ZoneObservation
	dnsRecords  map[string]DNSRecordObservation
	wafRulesets map[string]WAFRulesetObservation
	edgeRules   map[string]EdgeRuleObservation
	tunnels     map[string]TunnelObservation
	accessApps  map[string]AccessAppObservation
	logpushJobs map[string]LogpushJobObservation
	warnings    map[string]WarningObservation
}

// NewGeneration creates a deterministic accumulator bound to boundary.
func NewGeneration(boundary Boundary) (*Generation, error) {
	if err := validateBoundary(boundary); err != nil {
		return nil, err
	}
	boundary.ObservedAt = boundary.ObservedAt.UTC()
	return &Generation{
		boundary:    boundary,
		zones:       make(map[string]ZoneObservation),
		dnsRecords:  make(map[string]DNSRecordObservation),
		wafRulesets: make(map[string]WAFRulesetObservation),
		edgeRules:   make(map[string]EdgeRuleObservation),
		tunnels:     make(map[string]TunnelObservation),
		accessApps:  make(map[string]AccessAppObservation),
		logpushJobs: make(map[string]LogpushJobObservation),
		warnings:    make(map[string]WarningObservation),
	}, nil
}

func validateBoundary(b Boundary) error {
	if strings.TrimSpace(b.CollectorInstanceID) == "" {
		return fmt.Errorf("boundary collector_instance_id is required")
	}
	if strings.TrimSpace(b.ScopeID) == "" {
		return fmt.Errorf("boundary scope_id is required")
	}
	if strings.TrimSpace(b.GenerationID) == "" {
		return fmt.Errorf("boundary generation_id is required")
	}
	if strings.TrimSpace(b.SourceSystem) != SourceSystem {
		return fmt.Errorf("boundary source_system %q must be %q", b.SourceSystem, SourceSystem)
	}
	if strings.TrimSpace(b.SourceURI) == "" {
		return fmt.Errorf("boundary source_uri is required")
	}
	if b.ObservedAt.IsZero() {
		return fmt.Errorf("boundary observed_at is required")
	}
	return nil
}

// AddAccountSnapshot ingests all observations from snap into deduplicated buckets.
func (g *Generation) AddAccountSnapshot(snap AccountSnapshot) error {
	for _, z := range snap.Zones {
		if strings.TrimSpace(z.AccountID) == "" || strings.TrimSpace(z.ZoneID) == "" {
			return fmt.Errorf("zone observation requires account_id and zone_id")
		}
		g.zones[zoneStableKey(z.AccountID, z.ZoneID)] = z
	}
	for _, r := range snap.DNSRecords {
		if strings.TrimSpace(r.AccountID) == "" || strings.TrimSpace(r.ZoneID) == "" || strings.TrimSpace(r.RecordID) == "" {
			return fmt.Errorf("dns record observation requires account_id, zone_id, and record_id")
		}
		g.dnsRecords[dnsRecordStableKey(r.AccountID, r.ZoneID, r.RecordID)] = r
	}
	for _, rs := range snap.WAFRulesets {
		if strings.TrimSpace(rs.AccountID) == "" || strings.TrimSpace(rs.RulesetID) == "" {
			return fmt.Errorf("waf ruleset observation requires account_id and ruleset_id")
		}
		g.wafRulesets[wafRulesetStableKey(rs)] = rs
	}
	for _, er := range snap.EdgeRules {
		if strings.TrimSpace(er.AccountID) == "" || strings.TrimSpace(er.ZoneID) == "" || strings.TrimSpace(er.RuleID) == "" {
			return fmt.Errorf("edge rule observation requires account_id, zone_id, and rule_id")
		}
		g.edgeRules[edgeRuleStableKey(er)] = er
	}
	for _, t := range snap.Tunnels {
		if strings.TrimSpace(t.AccountID) == "" || strings.TrimSpace(t.TunnelID) == "" {
			return fmt.Errorf("tunnel observation requires account_id and tunnel_id")
		}
		g.tunnels[tunnelStableKey(t.AccountID, t.TunnelID)] = t
	}
	for _, a := range snap.AccessApps {
		if strings.TrimSpace(a.AccountID) == "" || strings.TrimSpace(a.AppID) == "" {
			return fmt.Errorf("access app observation requires account_id and app_id")
		}
		g.accessApps[accessAppStableKey(a.AccountID, a.AppID)] = a
	}
	for _, lp := range snap.LogpushJobs {
		if strings.TrimSpace(lp.AccountID) == "" || strings.TrimSpace(lp.JobID) == "" {
			return fmt.Errorf("logpush job observation requires account_id and job_id")
		}
		g.logpushJobs[logpushStableKey(lp)] = lp
	}
	for _, w := range snap.Warnings {
		if strings.TrimSpace(w.AccountID) == "" || strings.TrimSpace(w.WarningKind) == "" {
			return fmt.Errorf("warning observation requires account_id and warning_kind")
		}
		g.warnings[warningStableKey(w)] = w
	}
	return nil
}

// Build encodes every accumulated observation via factschema.EncodeCloudflare*
// and additively dual-emits canonical cloud.* facts (cloud.resource,
// cloud.dns_record, cloud.warning) via factschema.EncodeCloud*, returning
// envelopes in deterministic sorted order.
func (g *Generation) Build() ([]Envelope, error) {
	total := 2*len(g.zones) + 2*len(g.dnsRecords) + 2*len(g.wafRulesets) + len(g.edgeRules) +
		2*len(g.tunnels) + 2*len(g.accessApps) + 2*len(g.logpushJobs) + 2*len(g.warnings)
	envelopes := make([]Envelope, 0, total)

	if err := appendSortedDualEnvelopes(&envelopes, g.zones, g.encodeZone, func(_ string, v ZoneObservation) (Envelope, error) {
		return g.encodeCloudZone(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.dnsRecords, g.encodeDNSRecord, func(_ string, v DNSRecordObservation) (Envelope, error) {
		return g.encodeCloudDNSRecord(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.wafRulesets, g.encodeWAFRuleset, func(_ string, v WAFRulesetObservation) (Envelope, error) {
		return g.encodeCloudWAFRuleset(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedEnvelopes(&envelopes, g.edgeRules, func(k string, v EdgeRuleObservation) (Envelope, error) {
		return g.encodeEdgeRule(k, v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.tunnels, g.encodeTunnel, func(_ string, v TunnelObservation) (Envelope, error) {
		return g.encodeCloudTunnel(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.accessApps, g.encodeAccessApp, func(_ string, v AccessAppObservation) (Envelope, error) {
		return g.encodeCloudAccessApp(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.logpushJobs, g.encodeLogpushJob, func(_ string, v LogpushJobObservation) (Envelope, error) {
		return g.encodeCloudLogpushJob(v)
	}); err != nil {
		return nil, err
	}
	if err := appendSortedDualEnvelopes(&envelopes, g.warnings, g.encodeWarning, func(_ string, v WarningObservation) (Envelope, error) {
		return g.encodeCloudWarning(v)
	}); err != nil {
		return nil, err
	}

	sort.Slice(envelopes, func(i, j int) bool {
		if envelopes[i].FactKind != envelopes[j].FactKind {
			return envelopes[i].FactKind < envelopes[j].FactKind
		}
		return envelopes[i].StableFactKey < envelopes[j].StableFactKey
	})
	return envelopes, nil
}

func appendSortedDualEnvelopes[T any](
	out *[]Envelope,
	items map[string]T,
	buildLegacy func(string, T) (Envelope, error),
	buildCanonical func(string, T) (Envelope, error),
) error {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		legacyEnv, err := buildLegacy(k, items[k])
		if err != nil {
			return err
		}
		canonicalEnv, err := buildCanonical(k, items[k])
		if err != nil {
			return err
		}
		*out = append(*out, legacyEnv, canonicalEnv)
	}
	return nil
}

func appendSortedEnvelopes[T any](out *[]Envelope, items map[string]T, build func(string, T) (Envelope, error)) error {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env, err := build(k, items[k])
		if err != nil {
			return err
		}
		*out = append(*out, env)
	}
	return nil
}

// WarningCount returns the deduplicated collection warning count.
func (g *Generation) WarningCount() int {
	return len(g.warnings)
}

// DigestEvidence computes the deterministic SHA-256 evidence digest prefixed
// with "cloudflare:". An empty slice returns "" so empty scans never short-circuit.
func DigestEvidence(envelopes []Envelope) string {
	if len(envelopes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(envelopes))
	for _, env := range envelopes {
		payload, err := json.Marshal(env.Payload)
		if err != nil {
			payload = []byte(strings.TrimSpace(env.StableFactKey))
		}
		parts = append(parts, env.FactKind+"\x00"+env.StableFactKey+"\x00"+string(payload))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x01")))
	return "cloudflare:" + hex.EncodeToString(sum[:])
}

// GenerationTracker enforces per-scope monotonic fencing across claims.
type GenerationTracker struct {
	mu      sync.Mutex
	current map[string]int64
}

// NewGenerationTracker returns an empty thread-safe fencing tracker.
func NewGenerationTracker() *GenerationTracker {
	return &GenerationTracker{current: make(map[string]int64)}
}

// Accept checks fencingToken against the highest accepted token for scopeID.
func (t *GenerationTracker) Accept(scopeID, generationID string, fencingToken int64) error {
	_ = generationID
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.current[scopeID]; ok && fencingToken < cur {
		return ErrStaleGeneration
	}
	t.current[scopeID] = fencingToken
	return nil
}

// Current returns the highest accepted fencing token for scopeID, if any.
func (t *GenerationTracker) Current(scopeID string) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	token, ok := t.current[scopeID]
	return token, ok
}
