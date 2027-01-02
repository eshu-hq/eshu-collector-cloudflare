// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	cloudv1 "github.com/eshu-hq/eshu-sdk/factschema/cloud/v1"
)

const cloudRegionGlobal = "global"

func normalizedCloudflareResourceID(accountID, resourceType, resourceID string) string {
	return "cloudflare:" + sanitizeKeyPart(accountID) + ":" + cloudRegionGlobal + ":" + sanitizeKeyPart(resourceType) + ":" + sanitizeKeyPart(resourceID)
}

func normalizedScopedCloudflareResourceID(accountID, resourceType, scope, resourceID string) string {
	return "cloudflare:" + sanitizeKeyPart(accountID) + ":" + cloudRegionGlobal + ":" + sanitizeKeyPart(resourceType) + ":" + sanitizeKeyPart(scope) + ":" + sanitizeKeyPart(resourceID)
}

func cloudResourceStableKey(accountID, resourceType, scope, resourceID string) string {
	base := "cloud:resource:cloudflare:" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(resourceType)
	if strings.TrimSpace(scope) != "" {
		return base + ":" + sanitizeKeyPart(scope) + ":" + sanitizeKeyPart(resourceID)
	}
	return base + ":" + sanitizeKeyPart(resourceID)
}

func cloudDNSRecordStableKey(accountID, zoneID, recordID string) string {
	return "cloud:dns_record:cloudflare:" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(zoneID) + ":" + sanitizeKeyPart(recordID)
}

func cloudWarningStableKey(w WarningObservation) string {
	scope := scopeKeyPart(w.ZoneID)
	endpoint := "/"
	if w.Endpoint != nil {
		endpoint = *w.Endpoint
	}
	sum := sha256.Sum256([]byte(endpoint))
	epHash := hex.EncodeToString(sum[:8])
	return "cloud:warning:cloudflare:" + sanitizeKeyPart(w.AccountID) + ":" + sanitizeKeyPart(w.WarningKind) + ":" + scope + ":" + epHash
}

func scopeKeyPart(zoneID *string) string {
	if zoneID != nil && strings.TrimSpace(*zoneID) != "" {
		return sanitizeKeyPart(*zoneID)
	}
	return "account"
}

func firstNonBlank(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func ptrStr(s string) *string { return &s }
func ptrBool(b bool) *bool    { return &b }
func ptrInt64(n int64) *int64 { return &n }

func (g *Generation) encodeCloudResourceEnvelope(stableKey, recordID string, res cloudv1.Resource, redactions []sdk.Redaction) (Envelope, error) {
	payload, err := factschema.EncodeCloudResource(res)
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloud.resource (%s) payload: %w", res.ResourceType, err)
	}
	return g.makeEnvelope(factschema.FactKindCloudResource, stableKey, recordID, payload, redactions), nil
}

func (g *Generation) encodeCloudZone(z ZoneObservation) (Envelope, error) {
	attrs := make(map[string]any)
	if z.ZoneName != "" {
		attrs["zone_name"] = z.ZoneName
	}
	if z.AccountName != nil {
		attrs["account_name"] = *z.AccountName
	}
	if z.Paused != nil {
		attrs["paused"] = *z.Paused
	}
	if z.Type != nil {
		attrs["zone_type"] = *z.Type
	}
	if z.PlanName != nil {
		attrs["plan_name"] = *z.PlanName
	}
	if z.DevelopmentMode != nil {
		attrs["development_mode"] = *z.DevelopmentMode
	}
	if len(z.NameServers) > 0 {
		attrs["name_servers"] = z.NameServers
	}
	if len(z.OriginalNameServers) > 0 {
		attrs["original_name_servers"] = z.OriginalNameServers
	}
	if z.TLSMode != nil {
		attrs["tls_mode"] = *z.TLSMode
	}
	if z.MinTLSVersion != nil {
		attrs["min_tls_version"] = *z.MinTLSVersion
	}
	if z.AlwaysUseHTTPS != nil {
		attrs["always_use_https"] = *z.AlwaysUseHTTPS
	}

	res := cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            z.AccountID,
		ResourceID:           z.ZoneID,
		ResourceType:         factschema.FactKindCloudflareZone,
		Region:               ptrStr(cloudRegionGlobal),
		NormalizedResourceID: ptrStr(normalizedCloudflareResourceID(z.AccountID, factschema.FactKindCloudflareZone, z.ZoneID)),
		Name:                 strPtrIfNonEmpty(firstNonBlank(z.ZoneName, z.ZoneID)),
		State:                strPtrIfNonEmpty(z.Status),
		ServiceKind:          ptrStr("dns"),
		CorrelationAnchors:   z.CorrelationAnchors,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
		Attributes:           attrs,
	}
	stableKey := cloudResourceStableKey(z.AccountID, factschema.FactKindCloudflareZone, "", z.ZoneID)
	return g.encodeCloudResourceEnvelope(stableKey, z.ZoneID, res, nil)
}

func (g *Generation) encodeCloudWAFRuleset(rs WAFRulesetObservation) (Envelope, error) {
	attrs := make(map[string]any)
	if rs.Kind != "" {
		attrs["ruleset_kind"] = rs.Kind
	}
	if rs.Phase != "" {
		attrs["phase"] = rs.Phase
	}
	if rs.ZoneID != nil {
		attrs["zone_id"] = *rs.ZoneID
	}
	if rs.ZoneName != nil {
		attrs["zone_name"] = *rs.ZoneName
	}
	if rs.Version != nil {
		attrs["version"] = *rs.Version
	}
	if rs.Enabled != nil {
		attrs["enabled"] = *rs.Enabled
	}
	if rs.RuleCount != nil {
		attrs["rule_count"] = *rs.RuleCount
	}
	if rs.EnabledRuleCount != nil {
		attrs["enabled_rule_count"] = *rs.EnabledRuleCount
	}
	if len(rs.ActionCounts) > 0 {
		attrs["action_counts"] = rs.ActionCounts
	}
	if len(rs.ManagedRulesetRefs) > 0 {
		attrs["managed_ruleset_refs"] = rs.ManagedRulesetRefs
	}
	var redactions []sdk.Redaction
	if summaries, fingerprinted := wafRuleSummaryMaps(rs.RuleSummaries); len(summaries) > 0 {
		attrs["rule_summaries"] = summaries
		if fingerprinted {
			redactions = []sdk.Redaction{{Field: "payload.rule_summaries.expression", Reason: "waf_expression_fingerprinted"}}
		}
	}

	state := rs.Phase
	if rs.Enabled != nil {
		if *rs.Enabled {
			state = "enabled"
		} else {
			state = "disabled"
		}
	}
	res := cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            rs.AccountID,
		ResourceID:           rs.RulesetID,
		ResourceType:         factschema.FactKindCloudflareWAFRuleset,
		Region:               ptrStr(cloudRegionGlobal),
		NormalizedResourceID: ptrStr(normalizedScopedCloudflareResourceID(rs.AccountID, factschema.FactKindCloudflareWAFRuleset, scopeKeyPart(rs.ZoneID), rs.RulesetID)),
		Name:                 strPtrIfNonEmpty(firstNonBlank(rs.Name, rs.RulesetID)),
		State:                strPtrIfNonEmpty(state),
		ServiceKind:          ptrStr("waf"),
		CorrelationAnchors:   rs.CorrelationAnchors,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
		Attributes:           attrs,
	}
	stableKey := cloudResourceStableKey(rs.AccountID, factschema.FactKindCloudflareWAFRuleset, scopeKeyPart(rs.ZoneID), rs.RulesetID)
	return g.encodeCloudResourceEnvelope(stableKey, rs.RulesetID, res, redactions)
}

func wafRuleSummaryMaps(summaries []WAFRuleSummaryObservation) ([]any, bool) {
	if len(summaries) == 0 {
		return nil, false
	}
	out := make([]any, 0, len(summaries))
	fingerprinted := false
	for _, s := range summaries {
		entry := map[string]any{
			"rule_id": s.RuleID,
			"action":  s.Action,
			"enabled": s.Enabled,
		}
		if s.Ref != nil {
			entry["ref"] = *s.Ref
		}
		if s.Category != nil {
			entry["category"] = *s.Category
		}
		if s.Description != nil {
			entry["description"] = *s.Description
		}
		if s.ExpressionFingerprint != nil && *s.ExpressionFingerprint != "" {
			entry["expression_fingerprint"] = *s.ExpressionFingerprint
			fingerprinted = true
		}
		out = append(out, entry)
	}
	return out, fingerprinted
}

func (g *Generation) encodeCloudTunnel(t TunnelObservation) (Envelope, error) {
	attrs := make(map[string]any)
	if t.TunnelType != nil {
		attrs["tunnel_type"] = *t.TunnelType
	}
	if t.RemoteConfig != nil {
		attrs["remote_config"] = *t.RemoteConfig
	}
	if t.ConnectionCount != nil {
		attrs["connection_count"] = *t.ConnectionCount
	}
	if len(t.IngressHostnames) > 0 {
		attrs["ingress_hostnames"] = t.IngressHostnames
	}
	if len(t.OriginServices) > 0 {
		attrs["origin_services"] = t.OriginServices
	}
	if len(t.ConnectorVersions) > 0 {
		attrs["connector_versions"] = t.ConnectorVersions
	}
	if t.CreatedAt != nil {
		attrs["created_at"] = *t.CreatedAt
	}

	res := cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            t.AccountID,
		ResourceID:           t.TunnelID,
		ResourceType:         factschema.FactKindCloudflareZeroTrustTunnel,
		Region:               ptrStr(cloudRegionGlobal),
		NormalizedResourceID: ptrStr(normalizedCloudflareResourceID(t.AccountID, factschema.FactKindCloudflareZeroTrustTunnel, t.TunnelID)),
		Name:                 strPtrIfNonEmpty(firstNonBlank(t.Name, t.TunnelID)),
		State:                strPtrIfNonEmpty(t.Status),
		ServiceKind:          ptrStr("zero_trust"),
		CorrelationAnchors:   t.CorrelationAnchors,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
		Attributes:           attrs,
	}
	stableKey := cloudResourceStableKey(t.AccountID, factschema.FactKindCloudflareZeroTrustTunnel, "", t.TunnelID)
	return g.encodeCloudResourceEnvelope(stableKey, t.TunnelID, res, nil)
}

func (g *Generation) encodeCloudAccessApp(a AccessAppObservation) (Envelope, error) {
	attrs := make(map[string]any)
	if a.AppType != "" {
		attrs["app_type"] = a.AppType
	}
	if a.Domain != nil {
		attrs["domain"] = *a.Domain
	}
	if len(a.SelfHostedDomains) > 0 {
		attrs["self_hosted_domains"] = a.SelfHostedDomains
	}
	if a.SessionDuration != nil {
		attrs["session_duration"] = *a.SessionDuration
	}
	if a.AllowedIDPCount != nil {
		attrs["allowed_idp_count"] = *a.AllowedIDPCount
	}
	if a.PolicyCount != nil {
		attrs["policy_count"] = *a.PolicyCount
	}
	if a.ServiceAuthEnabled != nil {
		attrs["service_auth_enabled"] = *a.ServiceAuthEnabled
	}
	if a.AutoRedirectToIdentity != nil {
		attrs["auto_redirect_to_identity"] = *a.AutoRedirectToIdentity
	}

	res := cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            a.AccountID,
		ResourceID:           a.AppID,
		ResourceType:         factschema.FactKindCloudflareAccessApp,
		Region:               ptrStr(cloudRegionGlobal),
		NormalizedResourceID: ptrStr(normalizedCloudflareResourceID(a.AccountID, factschema.FactKindCloudflareAccessApp, a.AppID)),
		Name:                 strPtrIfNonEmpty(firstNonBlank(a.Name, derefString(a.Domain), a.AppID)),
		State:                strPtrIfNonEmpty(firstNonBlank(a.AppType, "configured")),
		ServiceKind:          ptrStr("access"),
		CorrelationAnchors:   a.CorrelationAnchors,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
		Attributes:           attrs,
	}
	stableKey := cloudResourceStableKey(a.AccountID, factschema.FactKindCloudflareAccessApp, "", a.AppID)
	return g.encodeCloudResourceEnvelope(stableKey, a.AppID, res, nil)
}

func (g *Generation) encodeCloudLogpushJob(lp LogpushJobObservation) (Envelope, error) {
	attrs := map[string]any{
		"enabled": lp.Enabled,
	}
	if lp.Dataset != "" {
		attrs["dataset"] = lp.Dataset
	}
	if lp.DestinationScheme != "" {
		attrs["destination_scheme"] = lp.DestinationScheme
	}
	if lp.ZoneID != nil {
		attrs["zone_id"] = *lp.ZoneID
	}
	if lp.ZoneName != nil {
		attrs["zone_name"] = *lp.ZoneName
	}
	if lp.DestinationHost != nil {
		attrs["destination_host"] = *lp.DestinationHost
	}
	if lp.DestinationBucket != nil {
		attrs["destination_bucket"] = *lp.DestinationBucket
	}
	if lp.DestinationPathPrefix != nil {
		attrs["destination_path_prefix"] = *lp.DestinationPathPrefix
	}
	if lp.DestinationFingerprint != nil {
		attrs["destination_fingerprint"] = *lp.DestinationFingerprint
	}
	if lp.Frequency != nil {
		attrs["frequency"] = *lp.Frequency
	}
	if lp.Kind != nil {
		attrs["job_kind"] = *lp.Kind
	}
	if lp.LastCompleteAt != nil {
		attrs["last_complete_at"] = *lp.LastCompleteAt
	}
	if lp.LastErrorAt != nil {
		attrs["last_error_at"] = *lp.LastErrorAt
	}

	state := "disabled"
	if lp.Enabled {
		state = "enabled"
	}
	res := cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            lp.AccountID,
		ResourceID:           lp.JobID,
		ResourceType:         factschema.FactKindCloudflareLogpushJob,
		Region:               ptrStr(cloudRegionGlobal),
		NormalizedResourceID: ptrStr(normalizedScopedCloudflareResourceID(lp.AccountID, factschema.FactKindCloudflareLogpushJob, scopeKeyPart(lp.ZoneID), lp.JobID)),
		Name:                 strPtrIfNonEmpty(firstNonBlank(derefString(lp.Name), lp.Dataset, lp.JobID)),
		State:                ptrStr(state),
		ServiceKind:          ptrStr("logpush"),
		CorrelationAnchors:   lp.CorrelationAnchors,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
		Attributes:           attrs,
	}
	redactions := []sdk.Redaction{{Field: "payload.destination_conf", Reason: "destination_credentials_stripped"}}
	stableKey := cloudResourceStableKey(lp.AccountID, factschema.FactKindCloudflareLogpushJob, scopeKeyPart(lp.ZoneID), lp.JobID)
	return g.encodeCloudResourceEnvelope(stableKey, lp.JobID, res, redactions)
}

func (g *Generation) encodeCloudDNSRecord(r DNSRecordObservation) (Envelope, error) {
	var targets []string
	if !r.TargetRedacted {
		if target := firstNonBlank(derefString(r.NormalizedTarget), derefString(r.Target)); target != "" {
			targets = []string{target}
		}
	}
	var targetFingerprints []string
	if r.TargetFingerprint != nil && strings.TrimSpace(*r.TargetFingerprint) != "" {
		targetFingerprints = []string{strings.TrimSpace(*r.TargetFingerprint)}
	}
	var targetCount *int64
	if len(targets) > 0 {
		targetCount = ptrInt64(int64(len(targets)))
	} else if len(targetFingerprints) > 0 {
		targetCount = ptrInt64(int64(len(targetFingerprints)))
	}

	payload, err := factschema.EncodeCloudDNSRecord(cloudv1.DNSRecord{
		Provider:             SourceSystem,
		ZoneID:               r.ZoneID,
		RecordType:           r.RecordType,
		AccountID:            strPtrIfNonEmpty(r.AccountID),
		Region:               ptrStr(cloudRegionGlobal),
		RecordID:             strPtrIfNonEmpty(r.RecordID),
		ZoneName:             r.ZoneName,
		ZoneNormalizedID:     ptrStr(normalizedCloudflareResourceID(r.AccountID, factschema.FactKindCloudflareZone, r.ZoneID)),
		RecordName:           strPtrIfNonEmpty(firstNonBlank(r.RecordName, r.NormalizedRecordName)),
		NormalizedRecordName: strPtrIfNonEmpty(r.NormalizedRecordName),
		Targets:              targets,
		TargetFingerprints:   targetFingerprints,
		TargetCount:          targetCount,
		TargetRedacted:       ptrBool(r.TargetRedacted),
		TTLSeconds:           r.TTLSeconds,
		Priority:             r.Priority,
		Proxied:              ptrBool(r.Proxied),
		Proxiable:            r.Proxiable,
		CorrelationAnchors:   r.CorrelationAnchors,
		Tags:                 r.Tags,
		Comment:              r.Comment,
		CollectorInstanceID:  strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloud.dns_record payload: %w", err)
	}
	var redactions []sdk.Redaction
	if r.TargetRedacted {
		redactions = []sdk.Redaction{{Field: "payload.targets", Reason: "sensitive_dns_record_content"}}
	}
	stableKey := cloudDNSRecordStableKey(r.AccountID, r.ZoneID, r.RecordID)
	return g.makeEnvelope(factschema.FactKindCloudDNSRecord, stableKey, r.RecordID, payload, redactions), nil
}

func (g *Generation) encodeCloudWarning(w WarningObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudWarning(cloudv1.Warning{
		Provider:            SourceSystem,
		WarningKind:         w.WarningKind,
		Outcome:             w.Outcome,
		AccountID:           strPtrIfNonEmpty(w.AccountID),
		Region:              ptrStr(cloudRegionGlobal),
		ZoneID:              w.ZoneID,
		Endpoint:            w.Endpoint,
		HTTPStatus:          w.HTTPStatus,
		Message:             w.Reason,
		Retryable:           w.Retryable,
		HiddenCount:         w.HiddenCount,
		CollectorInstanceID: strPtrIfNonEmpty(g.boundary.CollectorInstanceID),
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloud.warning payload: %w", err)
	}
	recID := w.WarningKind
	if w.Endpoint != nil && *w.Endpoint != "" {
		recID = w.WarningKind + ":" + *w.Endpoint
	}
	stableKey := cloudWarningStableKey(w)
	return g.makeEnvelope(factschema.FactKindCloudWarning, stableKey, recID, payload, nil), nil
}
