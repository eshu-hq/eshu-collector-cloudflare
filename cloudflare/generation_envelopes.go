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
	cloudflarev1 "github.com/eshu-hq/eshu-sdk/factschema/cloudflare/v1"
)

func zoneStableKey(accountID, zoneID string) string {
	return "cloudflare:" + factschema.FactKindCloudflareZone + ":" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(zoneID)
}

func dnsRecordStableKey(accountID, zoneID, recordID string) string {
	return "cloudflare:" + factschema.FactKindCloudflareDNSRecord + ":" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(zoneID) + ":" + sanitizeKeyPart(recordID)
}

func wafRulesetStableKey(rs WAFRulesetObservation) string {
	scope := "account"
	if rs.ZoneID != nil && strings.TrimSpace(*rs.ZoneID) != "" {
		scope = sanitizeKeyPart(*rs.ZoneID)
	}
	return "cloudflare:" + factschema.FactKindCloudflareWAFRuleset + ":" + sanitizeKeyPart(rs.AccountID) + ":" + scope + ":" + sanitizeKeyPart(rs.RulesetID)
}

func edgeRuleStableKey(er EdgeRuleObservation) string {
	return "cloudflare:" + factschema.FactKindCloudflareEdgeRule + ":" + sanitizeKeyPart(er.AccountID) + ":" + sanitizeKeyPart(er.ZoneID) + ":" + sanitizeKeyPart(er.RuleFamily) + ":" + sanitizeKeyPart(er.RuleID)
}

func tunnelStableKey(accountID, tunnelID string) string {
	return "cloudflare:" + factschema.FactKindCloudflareZeroTrustTunnel + ":" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(tunnelID)
}

func accessAppStableKey(accountID, appID string) string {
	return "cloudflare:" + factschema.FactKindCloudflareAccessApp + ":" + sanitizeKeyPart(accountID) + ":" + sanitizeKeyPart(appID)
}

func logpushStableKey(lp LogpushJobObservation) string {
	scope := "account"
	if lp.ZoneID != nil && strings.TrimSpace(*lp.ZoneID) != "" {
		scope = sanitizeKeyPart(*lp.ZoneID)
	}
	return "cloudflare:" + factschema.FactKindCloudflareLogpushJob + ":" + sanitizeKeyPart(lp.AccountID) + ":" + scope + ":" + sanitizeKeyPart(lp.JobID)
}

func warningStableKey(w WarningObservation) string {
	scope := "account"
	if w.ZoneID != nil && strings.TrimSpace(*w.ZoneID) != "" {
		scope = sanitizeKeyPart(*w.ZoneID)
	}
	endpoint := "/"
	if w.Endpoint != nil {
		endpoint = *w.Endpoint
	}
	sum := sha256.Sum256([]byte(endpoint))
	epHash := hex.EncodeToString(sum[:8])
	return "cloudflare:" + factschema.FactKindCloudflareCollectionWarning + ":" + sanitizeKeyPart(w.AccountID) + ":" + sanitizeKeyPart(w.WarningKind) + ":" + scope + ":" + epHash
}

func sanitizeKeyPart(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
}

func (g *Generation) makeEnvelope(kind, stableKey, recordID string, payload map[string]any, redactions []sdk.Redaction) Envelope {
	return Envelope{
		FactKind:         kind,
		SchemaVersion:    SchemaVersionV1,
		StableFactKey:    stableKey,
		SourceConfidence: sdk.SourceConfidenceReported,
		ObservedAt:       g.boundary.ObservedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: g.boundary.SourceSystem,
			ScopeID:      g.boundary.ScopeID,
			GenerationID: g.boundary.GenerationID,
			FactKey:      stableKey,
			URI:          g.boundary.SourceURI,
			RecordID:     recordID,
		},
		Payload:    payload,
		Redactions: redactions,
	}
}

func (g *Generation) encodeZone(stableKey string, z ZoneObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareZone(cloudflarev1.Zone{
		AccountID:           z.AccountID,
		ZoneID:              z.ZoneID,
		ZoneName:            z.ZoneName,
		Status:              z.Status,
		AccountName:         z.AccountName,
		Paused:              z.Paused,
		Type:                z.Type,
		PlanName:            z.PlanName,
		DevelopmentMode:     z.DevelopmentMode,
		NameServers:         z.NameServers,
		OriginalNameServers: z.OriginalNameServers,
		TLSMode:             z.TLSMode,
		MinTLSVersion:       z.MinTLSVersion,
		AlwaysUseHTTPS:      z.AlwaysUseHTTPS,
		CorrelationAnchors:  z.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_zone payload: %w", err)
	}
	return g.makeEnvelope(factschema.FactKindCloudflareZone, stableKey, z.ZoneID, payload, nil), nil
}

func (g *Generation) encodeDNSRecord(stableKey string, r DNSRecordObservation) (Envelope, error) {
	targetRedacted := r.TargetRedacted
	payload, err := factschema.EncodeCloudflareDNSRecord(cloudflarev1.DNSRecord{
		AccountID:            r.AccountID,
		ZoneID:               r.ZoneID,
		RecordID:             r.RecordID,
		RecordName:           r.RecordName,
		NormalizedRecordName: r.NormalizedRecordName,
		RecordType:           r.RecordType,
		Proxied:              r.Proxied,
		ZoneName:             r.ZoneName,
		Proxiable:            r.Proxiable,
		Target:               r.Target,
		NormalizedTarget:     r.NormalizedTarget,
		TargetFingerprint:    r.TargetFingerprint,
		TargetRedacted:       &targetRedacted,
		TTLSeconds:           r.TTLSeconds,
		Priority:             r.Priority,
		Comment:              r.Comment,
		Tags:                 r.Tags,
		CorrelationAnchors:   r.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_dns_record payload: %w", err)
	}
	var redactions []sdk.Redaction
	if r.TargetRedacted {
		redactions = []sdk.Redaction{{Field: "payload.target", Reason: "sensitive_dns_record_content"}}
	}
	return g.makeEnvelope(factschema.FactKindCloudflareDNSRecord, stableKey, r.RecordID, payload, redactions), nil
}

func (g *Generation) encodeWAFRuleset(stableKey string, rs WAFRulesetObservation) (Envelope, error) {
	summaries := make([]cloudflarev1.WAFRuleSummary, 0, len(rs.RuleSummaries))
	fingerprinted := false
	for _, s := range rs.RuleSummaries {
		if s.ExpressionFingerprint != nil && *s.ExpressionFingerprint != "" {
			fingerprinted = true
		}
		summaries = append(summaries, cloudflarev1.WAFRuleSummary{
			RuleID:                s.RuleID,
			Action:                s.Action,
			Enabled:               s.Enabled,
			Ref:                   s.Ref,
			Category:              s.Category,
			Description:           s.Description,
			ExpressionFingerprint: s.ExpressionFingerprint,
		})
	}
	payload, err := factschema.EncodeCloudflareWAFRuleset(cloudflarev1.WAFRuleset{
		AccountID:          rs.AccountID,
		RulesetID:          rs.RulesetID,
		Name:               rs.Name,
		Kind:               rs.Kind,
		Phase:              rs.Phase,
		ZoneID:             rs.ZoneID,
		ZoneName:           rs.ZoneName,
		Version:            rs.Version,
		Enabled:            rs.Enabled,
		RuleCount:          rs.RuleCount,
		EnabledRuleCount:   rs.EnabledRuleCount,
		ActionCounts:       rs.ActionCounts,
		ManagedRulesetRefs: rs.ManagedRulesetRefs,
		RuleSummaries:      summaries,
		CorrelationAnchors: rs.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_waf_ruleset payload: %w", err)
	}
	var redactions []sdk.Redaction
	if fingerprinted {
		redactions = []sdk.Redaction{{Field: "payload.rule_summaries.expression", Reason: "waf_expression_fingerprinted"}}
	}
	return g.makeEnvelope(factschema.FactKindCloudflareWAFRuleset, stableKey, rs.RulesetID, payload, redactions), nil
}

func (g *Generation) encodeEdgeRule(stableKey string, er EdgeRuleObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareEdgeRule(cloudflarev1.EdgeRule{
		AccountID:             er.AccountID,
		ZoneID:                er.ZoneID,
		RuleID:                er.RuleID,
		RuleFamily:            er.RuleFamily,
		Enabled:               er.Enabled,
		ZoneName:              er.ZoneName,
		RulesetID:             er.RulesetID,
		Phase:                 er.Phase,
		Description:           er.Description,
		Action:                er.Action,
		Priority:              er.Priority,
		TargetHostnames:       er.TargetHostnames,
		OriginHostOverride:    er.OriginHostOverride,
		OriginPortOverride:    er.OriginPortOverride,
		ModifiedHeaderNames:   er.ModifiedHeaderNames,
		ExpressionFingerprint: er.ExpressionFingerprint,
		CorrelationAnchors:    er.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_edge_rule payload: %w", err)
	}
	var redactions []sdk.Redaction
	if er.ExpressionFingerprint != nil && *er.ExpressionFingerprint != "" {
		redactions = append(redactions, sdk.Redaction{Field: "payload.expression", Reason: "edge_rule_expression_fingerprinted"})
	}
	if len(er.ModifiedHeaderNames) > 0 {
		redactions = append(redactions, sdk.Redaction{Field: "payload.modified_header_values", Reason: "header_values_stripped"})
	}
	return g.makeEnvelope(factschema.FactKindCloudflareEdgeRule, stableKey, er.RuleID, payload, redactions), nil
}

func (g *Generation) encodeTunnel(stableKey string, t TunnelObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareZeroTrustTunnel(cloudflarev1.ZeroTrustTunnel{
		AccountID:          t.AccountID,
		TunnelID:           t.TunnelID,
		Name:               t.Name,
		Status:             t.Status,
		TunnelType:         t.TunnelType,
		RemoteConfig:       t.RemoteConfig,
		ConnectionCount:    t.ConnectionCount,
		IngressHostnames:   t.IngressHostnames,
		OriginServices:     t.OriginServices,
		ConnectorVersions:  t.ConnectorVersions,
		CreatedAt:          t.CreatedAt,
		CorrelationAnchors: t.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_zero_trust_tunnel payload: %w", err)
	}
	return g.makeEnvelope(factschema.FactKindCloudflareZeroTrustTunnel, stableKey, t.TunnelID, payload, nil), nil
}

func (g *Generation) encodeAccessApp(stableKey string, a AccessAppObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareAccessApp(cloudflarev1.AccessApp{
		AccountID:              a.AccountID,
		AppID:                  a.AppID,
		Name:                   a.Name,
		AppType:                a.AppType,
		Domain:                 a.Domain,
		SelfHostedDomains:      a.SelfHostedDomains,
		SessionDuration:        a.SessionDuration,
		AllowedIDPCount:        a.AllowedIDPCount,
		PolicyCount:            a.PolicyCount,
		ServiceAuthEnabled:     a.ServiceAuthEnabled,
		AutoRedirectToIdentity: a.AutoRedirectToIdentity,
		CorrelationAnchors:     a.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_access_app payload: %w", err)
	}
	return g.makeEnvelope(factschema.FactKindCloudflareAccessApp, stableKey, a.AppID, payload, nil), nil
}

func (g *Generation) encodeLogpushJob(stableKey string, lp LogpushJobObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareLogpushJob(cloudflarev1.LogpushJob{
		AccountID:              lp.AccountID,
		JobID:                  lp.JobID,
		Dataset:                lp.Dataset,
		Enabled:                lp.Enabled,
		DestinationScheme:      lp.DestinationScheme,
		ZoneID:                 lp.ZoneID,
		ZoneName:               lp.ZoneName,
		Name:                   lp.Name,
		DestinationHost:        lp.DestinationHost,
		DestinationBucket:      lp.DestinationBucket,
		DestinationPathPrefix:  lp.DestinationPathPrefix,
		DestinationFingerprint: lp.DestinationFingerprint,
		Frequency:              lp.Frequency,
		Kind:                   lp.Kind,
		LastCompleteAt:         lp.LastCompleteAt,
		LastErrorAt:            lp.LastErrorAt,
		CorrelationAnchors:     lp.CorrelationAnchors,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_logpush_job payload: %w", err)
	}
	redactions := []sdk.Redaction{{Field: "payload.destination_conf", Reason: "destination_credentials_stripped"}}
	return g.makeEnvelope(factschema.FactKindCloudflareLogpushJob, stableKey, lp.JobID, payload, redactions), nil
}

func (g *Generation) encodeWarning(stableKey string, w WarningObservation) (Envelope, error) {
	payload, err := factschema.EncodeCloudflareCollectionWarning(cloudflarev1.CollectionWarning{
		AccountID:   w.AccountID,
		WarningKind: w.WarningKind,
		Outcome:     w.Outcome,
		ZoneID:      w.ZoneID,
		Endpoint:    w.Endpoint,
		HTTPStatus:  w.HTTPStatus,
		Reason:      w.Reason,
		Retryable:   w.Retryable,
		HiddenCount: w.HiddenCount,
	})
	if err != nil {
		return Envelope{}, fmt.Errorf("encode cloudflare_collection_warning payload: %w", err)
	}
	recID := w.WarningKind
	if w.Endpoint != nil && *w.Endpoint != "" {
		recID = w.WarningKind + ":" + *w.Endpoint
	}
	return g.makeEnvelope(factschema.FactKindCloudflareCollectionWarning, stableKey, recID, payload, nil), nil
}
