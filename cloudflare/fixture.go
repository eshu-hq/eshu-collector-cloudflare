// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

// FixtureDocument is the synthetic JSON fixture shape consumed by FixtureProvider
// without storing raw secrets, credentials, or rule expressions.
type FixtureDocument struct {
	AccountID   string            `json:"account_id"`
	AccountName string            `json:"account_name,omitempty"`
	ObservedAt  string            `json:"observed_at,omitempty"`
	Partial     bool              `json:"partial,omitempty"`
	Zones       []FixtureZone     `json:"zones"`
	Tunnels     []FixtureTunnel   `json:"tunnels,omitempty"`
	AccessApps  []FixtureApp      `json:"access_apps,omitempty"`
	LogpushJobs []FixtureLogpush  `json:"logpush_jobs,omitempty"`
	Warnings    []FixtureWarning  `json:"warnings,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// FixtureZone models a synthetic zone and its zone-scoped resources in a fixture.
type FixtureZone struct {
	ID                  string              `json:"id"`
	Name                string              `json:"name"`
	Status              string              `json:"status"`
	Paused              *bool               `json:"paused,omitempty"`
	Type                *string             `json:"type,omitempty"`
	PlanName            *string             `json:"plan_name,omitempty"`
	DevelopmentMode     *bool               `json:"development_mode,omitempty"`
	NameServers         []string            `json:"name_servers,omitempty"`
	OriginalNameServers []string            `json:"original_name_servers,omitempty"`
	TLSMode             *string             `json:"tls_mode,omitempty"`
	MinTLSVersion       *string             `json:"min_tls_version,omitempty"`
	AlwaysUseHTTPS      *bool               `json:"always_use_https,omitempty"`
	DNSRecords          []FixtureDNSRecord  `json:"dns_records,omitempty"`
	WAFRulesets         []FixtureWAFRuleset `json:"waf_rulesets,omitempty"`
	EdgeRules           []FixtureEdgeRule   `json:"edge_rules,omitempty"`
	LogpushJobs         []FixtureLogpush    `json:"logpush_jobs,omitempty"`
}

// FixtureDNSRecord models one synthetic DNS record.
type FixtureDNSRecord struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Proxied    bool     `json:"proxied"`
	Proxiable  *bool    `json:"proxiable,omitempty"`
	Content    string   `json:"content,omitempty"`
	TTLSeconds *int64   `json:"ttl_seconds,omitempty"`
	Priority   *int32   `json:"priority,omitempty"`
	Comment    *string  `json:"comment,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// FixtureWAFRule models one synthetic WAF rule summary without raw expressions.
type FixtureWAFRule struct {
	ID              string  `json:"id"`
	Action          string  `json:"action"`
	Enabled         bool    `json:"enabled"`
	Ref             *string `json:"ref,omitempty"`
	Category        *string `json:"category,omitempty"`
	Description     *string `json:"description,omitempty"`
	ManagedRuleset  *string `json:"managed_ruleset,omitempty"`
	ExpressionLabel string  `json:"expression_label,omitempty"`
}

// FixtureWAFRuleset models one synthetic WAF ruleset.
type FixtureWAFRuleset struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Kind    string           `json:"kind"`
	Phase   string           `json:"phase"`
	Version *string          `json:"version,omitempty"`
	Enabled *bool            `json:"enabled,omitempty"`
	Rules   []FixtureWAFRule `json:"rules,omitempty"`
}

// FixtureEdgeRule models one synthetic edge rule (origin, transform, or page rule).
type FixtureEdgeRule struct {
	ID                  string   `json:"id"`
	RuleFamily          string   `json:"rule_family"`
	Enabled             bool     `json:"enabled"`
	RulesetID           *string  `json:"ruleset_id,omitempty"`
	Phase               *string  `json:"phase,omitempty"`
	Description         *string  `json:"description,omitempty"`
	Action              *string  `json:"action,omitempty"`
	Priority            *int32   `json:"priority,omitempty"`
	TargetHostnames     []string `json:"target_hostnames,omitempty"`
	OriginHostOverride  *string  `json:"origin_host_override,omitempty"`
	OriginPortOverride  *int32   `json:"origin_port_override,omitempty"`
	ModifiedHeaderNames []string `json:"modified_header_names,omitempty"`
	ExpressionLabel     string   `json:"expression_label,omitempty"`
}

// FixtureTunnel models one synthetic Zero Trust tunnel.
type FixtureTunnel struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Status            string   `json:"status"`
	TunnelType        *string  `json:"tunnel_type,omitempty"`
	RemoteConfig      *bool    `json:"remote_config,omitempty"`
	ConnectionCount   *int32   `json:"connection_count,omitempty"`
	IngressHostnames  []string `json:"ingress_hostnames,omitempty"`
	OriginServices    []string `json:"origin_services,omitempty"`
	ConnectorVersions []string `json:"connector_versions,omitempty"`
	CreatedAt         *string  `json:"created_at,omitempty"`
}

// FixtureApp models one synthetic Zero Trust Access application.
type FixtureApp struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Type                   string   `json:"type"`
	Domain                 *string  `json:"domain,omitempty"`
	SelfHostedDomains      []string `json:"self_hosted_domains,omitempty"`
	SessionDuration        *string  `json:"session_duration,omitempty"`
	AllowedIDPCount        *int32   `json:"allowed_idp_count,omitempty"`
	PolicyCount            *int32   `json:"policy_count,omitempty"`
	ServiceAuthEnabled     *bool    `json:"service_auth_enabled,omitempty"`
	AutoRedirectToIdentity *bool    `json:"auto_redirect_to_identity,omitempty"`
}

// FixtureLogpush models one synthetic Logpush job metadata record.
type FixtureLogpush struct {
	ID              string  `json:"id"`
	Dataset         string  `json:"dataset"`
	Enabled         bool    `json:"enabled"`
	Name            *string `json:"name,omitempty"`
	DestinationConf string  `json:"destination_conf"`
	Frequency       *string `json:"frequency,omitempty"`
	Kind            *string `json:"kind,omitempty"`
	LastCompleteAt  *string `json:"last_complete_at,omitempty"`
	LastErrorAt     *string `json:"last_error_at,omitempty"`
}

// FixtureWarning models one synthetic collection warning.
type FixtureWarning struct {
	WarningKind string  `json:"warning_kind"`
	Outcome     string  `json:"outcome"`
	ZoneID      *string `json:"zone_id,omitempty"`
	Endpoint    *string `json:"endpoint,omitempty"`
	HTTPStatus  *int32  `json:"http_status,omitempty"`
	Reason      *string `json:"reason,omitempty"`
	Retryable   *bool   `json:"retryable,omitempty"`
	HiddenCount *int64  `json:"hidden_count,omitempty"`
}

// FixtureProvider serves a parsed FixtureDocument as an AccountProvider.
type FixtureProvider struct {
	doc FixtureDocument
}

// LoadFixtureProvider decodes a bounded JSON fixture reader into a FixtureProvider.
func LoadFixtureProvider(r io.Reader) (*FixtureProvider, error) {
	if r == nil {
		return nil, fmt.Errorf("fixture reader is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxFixtureBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read cloudflare fixture: %w", err)
	}
	if len(raw) > maxFixtureBytes {
		return nil, fmt.Errorf("cloudflare fixture exceeds %d bytes", maxFixtureBytes)
	}
	var doc FixtureDocument
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode cloudflare fixture: %w", err)
	}
	if strings.TrimSpace(doc.AccountID) == "" {
		return nil, fmt.Errorf("cloudflare fixture requires account_id")
	}
	for i, w := range doc.Warnings {
		if !isAllowedWarningKind(w.WarningKind) {
			return nil, fmt.Errorf("cloudflare fixture warnings[%d]: unsupported warning_kind", i)
		}
		if !isAllowedWarningOutcome(w.Outcome) {
			return nil, fmt.Errorf("cloudflare fixture warnings[%d]: unsupported outcome", i)
		}
	}
	return &FixtureProvider{doc: doc}, nil
}

// AccountID returns the fixture's declared Cloudflare account identifier.
func (p *FixtureProvider) AccountID() string {
	return strings.TrimSpace(p.doc.AccountID)
}

// CollectAccount translates the synthetic fixture into a sanitized AccountSnapshot.
func (p *FixtureProvider) CollectAccount(_ context.Context, req CollectAccountRequest) (AccountSnapshot, error) {
	if req.RedactionKey.IsZero() {
		return AccountSnapshot{}, fmt.Errorf("redaction key is required")
	}
	accountID := strings.TrimSpace(p.doc.AccountID)
	if req.AccountID != "" && req.AccountID != accountID {
		return AccountSnapshot{}, fmt.Errorf("fixture account_id %q does not match requested %q", accountID, req.AccountID)
	}
	observedAt := time.Now().UTC()
	if strings.TrimSpace(p.doc.ObservedAt) != "" {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(p.doc.ObservedAt)); err == nil {
			observedAt = parsed.UTC()
		}
	}
	snap := AccountSnapshot{
		AccountID:   accountID,
		AccountName: strings.TrimSpace(p.doc.AccountName),
		ObservedAt:  observedAt,
		Partial:     p.doc.Partial || len(p.doc.Warnings) > 0,
	}
	if snap.AccountName == "" {
		snap.AccountName = strings.TrimSpace(req.AccountName)
	}
	if err := p.collectFixtureZones(accountID, makeZoneFilter(req.ZoneIDs), req.RedactionKey, &snap); err != nil {
		return AccountSnapshot{}, err
	}
	for _, tun := range p.doc.Tunnels {
		snap.Tunnels = append(snap.Tunnels, buildTunnelObs(accountID, tun))
	}
	for _, app := range p.doc.AccessApps {
		snap.AccessApps = append(snap.AccessApps, buildAccessAppObs(accountID, app))
	}
	for _, lp := range p.doc.LogpushJobs {
		obs, err := buildLogpushObs(accountID, nil, nil, lp, req.RedactionKey)
		if err != nil {
			return AccountSnapshot{}, err
		}
		snap.LogpushJobs = append(snap.LogpushJobs, obs)
	}
	for _, w := range p.doc.Warnings {
		snap.Warnings = append(snap.Warnings, WarningObservation{
			AccountID:   accountID,
			WarningKind: w.WarningKind,
			Outcome:     w.Outcome,
			ZoneID:      w.ZoneID,
			Endpoint:    w.Endpoint,
			HTTPStatus:  w.HTTPStatus,
			Reason:      w.Reason,
			Retryable:   w.Retryable,
			HiddenCount: w.HiddenCount,
		})
	}
	return snap, nil
}

func (p *FixtureProvider) collectFixtureZones(accountID string, filter map[string]bool, key redact.Key, snap *AccountSnapshot) error {
	for _, fz := range p.doc.Zones {
		if len(filter) > 0 && !filter[fz.ID] {
			continue
		}
		zName := redact.NormalizeDNSName(fz.Name)
		snap.Zones = append(snap.Zones, ZoneObservation{
			AccountID:           accountID,
			ZoneID:              fz.ID,
			ZoneName:            zName,
			Status:              fz.Status,
			AccountName:         strPtrIfNonEmpty(snap.AccountName),
			Paused:              fz.Paused,
			Type:                fz.Type,
			PlanName:            fz.PlanName,
			DevelopmentMode:     fz.DevelopmentMode,
			NameServers:         normalizeHosts(fz.NameServers),
			OriginalNameServers: normalizeHosts(fz.OriginalNameServers),
			TLSMode:             fz.TLSMode,
			MinTLSVersion:       fz.MinTLSVersion,
			AlwaysUseHTTPS:      fz.AlwaysUseHTTPS,
			CorrelationAnchors:  sortedUnique([]string{"dns:" + zName, "zone:" + fz.ID}),
		})
		for _, rec := range fz.DNSRecords {
			obs, err := buildDNSRecordObs(accountID, fz.ID, zName, rec, key)
			if err != nil {
				return err
			}
			snap.DNSRecords = append(snap.DNSRecords, obs)
		}
		for _, rs := range fz.WAFRulesets {
			obs, err := buildFixtureWAFRuleset(accountID, fz.ID, zName, rs, key)
			if err != nil {
				return err
			}
			snap.WAFRulesets = append(snap.WAFRulesets, obs)
		}
		for _, er := range fz.EdgeRules {
			obs, err := buildFixtureEdgeRule(accountID, fz.ID, zName, er, key)
			if err != nil {
				return err
			}
			snap.EdgeRules = append(snap.EdgeRules, obs)
		}
		for _, lp := range fz.LogpushJobs {
			obs, err := buildLogpushObs(accountID, strPtrIfNonEmpty(fz.ID), strPtrIfNonEmpty(zName), lp, key)
			if err != nil {
				return err
			}
			snap.LogpushJobs = append(snap.LogpushJobs, obs)
		}
	}
	return nil
}

func buildFixtureWAFRuleset(accountID, zoneID, zoneName string, rs FixtureWAFRuleset, key redact.Key) (WAFRulesetObservation, error) {
	actionCounts := make(map[string]int32)
	managedSet := make(map[string]struct{})
	summaries := make([]WAFRuleSummaryObservation, 0, len(rs.Rules))
	var enabledCount int32
	for _, r := range rs.Rules {
		if r.Action != "" {
			actionCounts[r.Action]++
		}
		if r.Enabled {
			enabledCount++
		}
		if r.ManagedRuleset != nil && *r.ManagedRuleset != "" {
			managedSet[*r.ManagedRuleset] = struct{}{}
		}
		fp, err := redact.ExpressionFingerprint(r.ExpressionLabel, "cloudflare_waf_ruleset", key)
		if err != nil {
			return WAFRulesetObservation{}, err
		}
		summaries = append(summaries, WAFRuleSummaryObservation{
			RuleID:                r.ID,
			Action:                r.Action,
			Enabled:               r.Enabled,
			Ref:                   r.Ref,
			Category:              r.Category,
			Description:           safePtrDescription(r.Description),
			ExpressionFingerprint: strPtrIfNonEmpty(fp),
		})
	}
	ruleCount := clampInt32(len(rs.Rules))
	return WAFRulesetObservation{
		AccountID:          accountID,
		RulesetID:          rs.ID,
		Name:               rs.Name,
		Kind:               rs.Kind,
		Phase:              rs.Phase,
		ZoneID:             strPtrIfNonEmpty(zoneID),
		ZoneName:           strPtrIfNonEmpty(zoneName),
		Version:            rs.Version,
		Enabled:            rs.Enabled,
		RuleCount:          &ruleCount,
		EnabledRuleCount:   &enabledCount,
		ActionCounts:       nonEmptyCountMap(actionCounts),
		ManagedRulesetRefs: sortedKeys(managedSet),
		RuleSummaries:      summaries,
		CorrelationAnchors: sortedUnique([]string{"zone:" + zoneID}),
	}, nil
}

func buildFixtureEdgeRule(accountID, zoneID, zoneName string, er FixtureEdgeRule, key redact.Key) (EdgeRuleObservation, error) {
	fp, err := redact.ExpressionFingerprint(er.ExpressionLabel, "cloudflare_edge_rule", key)
	if err != nil {
		return EdgeRuleObservation{}, err
	}
	anchors := []string{"zone:" + zoneID}
	for _, h := range normalizeHosts(er.TargetHostnames) {
		anchors = append(anchors, "hostname:"+h)
	}
	if er.OriginHostOverride != nil && *er.OriginHostOverride != "" {
		anchors = append(anchors, "origin:"+redact.NormalizeDNSName(*er.OriginHostOverride))
	}
	return EdgeRuleObservation{
		AccountID:             accountID,
		ZoneID:                zoneID,
		ZoneName:              strPtrIfNonEmpty(zoneName),
		RuleID:                er.ID,
		RuleFamily:            er.RuleFamily,
		Enabled:               er.Enabled,
		RulesetID:             er.RulesetID,
		Phase:                 er.Phase,
		Description:           safePtrDescription(er.Description),
		Action:                er.Action,
		Priority:              er.Priority,
		TargetHostnames:       normalizeHosts(er.TargetHostnames),
		OriginHostOverride:    strPtrIfNonEmptyPtr(er.OriginHostOverride),
		OriginPortOverride:    er.OriginPortOverride,
		ModifiedHeaderNames:   sortedUnique(er.ModifiedHeaderNames),
		ExpressionFingerprint: strPtrIfNonEmpty(fp),
		CorrelationAnchors:    sortedUnique(anchors),
	}, nil
}
