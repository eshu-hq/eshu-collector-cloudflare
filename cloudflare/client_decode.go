// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"net/url"
	"sort"
	"strings"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

func buildDNSRecordObs(accountID, zoneID, zoneName string, rec FixtureDNSRecord, key redact.Key) (DNSRecordObservation, error) {
	target, err := redact.ClassifyDNSTarget(rec.Type, rec.Content, key)
	if err != nil {
		return DNSRecordObservation{}, err
	}
	normName := redact.NormalizeDNSName(rec.Name)
	anchors := []string{"hostname:" + normName}
	if !target.TargetRedacted && target.NormalizedTarget != nil && *target.NormalizedTarget != "" {
		anchors = append(anchors, "target:"+*target.NormalizedTarget)
	}
	var comment *string
	if rec.Comment != nil && strings.TrimSpace(*rec.Comment) != "" && !redact.LooksSecretLike(*rec.Comment) {
		c := strings.TrimSpace(*rec.Comment)
		comment = &c
	}
	return DNSRecordObservation{
		AccountID:            accountID,
		ZoneID:               zoneID,
		ZoneName:             strPtrIfNonEmpty(zoneName),
		RecordID:             strings.TrimSpace(rec.ID),
		RecordName:           strings.TrimSpace(rec.Name),
		NormalizedRecordName: normName,
		RecordType:           strings.ToUpper(strings.TrimSpace(rec.Type)),
		Proxied:              rec.Proxied,
		Proxiable:            rec.Proxiable,
		Target:               target.Target,
		NormalizedTarget:     target.NormalizedTarget,
		TargetFingerprint:    target.TargetFingerprint,
		TargetRedacted:       target.TargetRedacted,
		TTLSeconds:           rec.TTLSeconds,
		Priority:             rec.Priority,
		Comment:              comment,
		Tags:                 sortedUnique(rec.Tags),
		CorrelationAnchors:   sortedUnique(anchors),
	}, nil
}

func buildWAFRulesetFromAPI(accountID, zoneID, zoneName string, rs apiRulesetDetail, key redact.Key) (WAFRulesetObservation, error) {
	actionCounts := make(map[string]int32)
	managedSet := make(map[string]struct{})
	summaries := make([]WAFRuleSummaryObservation, 0, len(rs.Rules))
	var enabledCount int32
	for _, r := range rs.Rules {
		action := strings.TrimSpace(r.Action)
		if action != "" {
			actionCounts[action]++
		}
		if r.Enabled {
			enabledCount++
		}
		if action == "execute" && strings.TrimSpace(r.ActionParameters.ID) != "" {
			managedSet[strings.TrimSpace(r.ActionParameters.ID)] = struct{}{}
		}
		fp, err := redact.ExpressionFingerprint(r.Expression, "cloudflare_waf_ruleset", key)
		if err != nil {
			return WAFRulesetObservation{}, err
		}
		var category *string
		if len(r.Categories) > 0 {
			category = strPtrIfNonEmpty(strings.Join(r.Categories, ","))
		}
		summaries = append(summaries, WAFRuleSummaryObservation{
			RuleID:                strings.TrimSpace(r.ID),
			Action:                action,
			Enabled:               r.Enabled,
			Ref:                   strPtrIfNonEmpty(r.Ref),
			Category:              category,
			Description:           safeDescription(r.Description),
			ExpressionFingerprint: strPtrIfNonEmpty(fp),
		})
	}
	ruleCount := int32(len(rs.Rules)) // #nosec G115 -- bounded ruleset limits
	enabledFlag := enabledCount > 0 || ruleCount == 0
	return WAFRulesetObservation{
		AccountID:          accountID,
		RulesetID:          strings.TrimSpace(rs.ID),
		Name:               strings.TrimSpace(rs.Name),
		Kind:               strings.TrimSpace(rs.Kind),
		Phase:              strings.TrimSpace(rs.Phase),
		ZoneID:             strPtrIfNonEmpty(zoneID),
		ZoneName:           strPtrIfNonEmpty(zoneName),
		Version:            strPtrIfNonEmpty(rs.Version),
		Enabled:            &enabledFlag,
		RuleCount:          &ruleCount,
		EnabledRuleCount:   &enabledCount,
		ActionCounts:       nonEmptyCountMap(actionCounts),
		ManagedRulesetRefs: sortedKeys(managedSet),
		RuleSummaries:      summaries,
		CorrelationAnchors: sortedUnique([]string{"zone:" + zoneID}),
	}, nil
}

func buildEdgeRulesFromAPI(accountID, zoneID, zoneName string, rs apiRulesetDetail, key redact.Key) ([]EdgeRuleObservation, error) {
	family := "origin_rule"
	if rs.Phase == "http_request_late_transform" {
		family = "transform_rule"
	}
	out := make([]EdgeRuleObservation, 0, len(rs.Rules))
	for i, r := range rs.Rules {
		fp, err := redact.ExpressionFingerprint(r.Expression, "cloudflare_edge_rule", key)
		if err != nil {
			return nil, err
		}
		var originHost *string
		var originPort *int32
		if r.ActionParameters.Origin != nil {
			if h := redact.NormalizeDNSName(r.ActionParameters.Origin.Host); h != "" {
				originHost = &h
			}
			originPort = r.ActionParameters.Origin.Port
		}
		headerNames := make([]string, 0, len(r.ActionParameters.Headers))
		for name := range r.ActionParameters.Headers {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				headerNames = append(headerNames, trimmed)
			}
		}
		sort.Strings(headerNames)
		prio := int32(i + 1) // #nosec G115 -- bounded ruleset index
		anchors := []string{"zone:" + zoneID}
		if originHost != nil {
			anchors = append(anchors, "origin:"+*originHost)
		}
		out = append(out, EdgeRuleObservation{
			AccountID:             accountID,
			ZoneID:                zoneID,
			ZoneName:              strPtrIfNonEmpty(zoneName),
			RuleID:                strings.TrimSpace(r.ID),
			RuleFamily:            family,
			Enabled:               r.Enabled,
			RulesetID:             strPtrIfNonEmpty(rs.ID),
			Phase:                 strPtrIfNonEmpty(rs.Phase),
			Description:           safeDescription(r.Description),
			Action:                strPtrIfNonEmpty(r.Action),
			Priority:              &prio,
			OriginHostOverride:    originHost,
			OriginPortOverride:    originPort,
			ModifiedHeaderNames:   headerNames,
			ExpressionFingerprint: strPtrIfNonEmpty(fp),
			CorrelationAnchors:    sortedUnique(anchors),
		})
	}
	return out, nil
}

func buildPageRuleFromAPI(accountID, zoneID, zoneName string, pr apiPageRule, key redact.Key) (EdgeRuleObservation, error) {
	var hosts []string
	var rawTargets []string
	for _, t := range pr.Targets {
		val := strings.TrimSpace(t.Constraint.Value)
		if val == "" {
			continue
		}
		rawTargets = append(rawTargets, t.Target+":"+t.Constraint.Operator+":"+val)
		if host := extractPatternHostname(val); host != "" {
			hosts = append(hosts, host)
		}
	}
	fp, err := redact.ExpressionFingerprint(strings.Join(rawTargets, "|"), "cloudflare_edge_rule.page_rule", key)
	if err != nil {
		return EdgeRuleObservation{}, err
	}
	actions := make([]string, 0, len(pr.Actions))
	for _, a := range pr.Actions {
		if id := strings.TrimSpace(a.ID); id != "" {
			actions = append(actions, id)
		}
	}
	sort.Strings(actions)
	prio := pr.Priority
	anchors := []string{"zone:" + zoneID}
	for _, h := range hosts {
		anchors = append(anchors, "hostname:"+h)
	}
	return EdgeRuleObservation{
		AccountID:             accountID,
		ZoneID:                zoneID,
		ZoneName:              strPtrIfNonEmpty(zoneName),
		RuleID:                strings.TrimSpace(pr.ID),
		RuleFamily:            "page_rule",
		Enabled:               strings.EqualFold(strings.TrimSpace(pr.Status), "active"),
		Action:                strPtrIfNonEmpty(strings.Join(actions, ",")),
		Priority:              &prio,
		TargetHostnames:       sortedUnique(hosts),
		ExpressionFingerprint: strPtrIfNonEmpty(fp),
		CorrelationAnchors:    sortedUnique(anchors),
	}, nil
}

func extractPatternHostname(pattern string) string {
	trimmed := strings.TrimSpace(pattern)
	if idx := strings.IndexAny(trimmed, "?#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if strings.Contains(trimmed, "://") {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
			return redact.NormalizeDNSName(parsed.Hostname())
		}
	}
	host, _, _ := strings.Cut(trimmed, "/")
	if host == "" {
		return ""
	}
	hostOnly, _, _ := strings.Cut(host, ":")
	return redact.NormalizeDNSName(hostOnly)
}
