// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

func (c *Client) collectZones(ctx context.Context, accountID string, filter map[string]bool, key redact.Key, snap *AccountSnapshot) error {
	query := url.Values{}
	query.Set("account.id", accountID)
	zones, truncated, err := getPaginatedList[apiZone](c, ctx, "list_zones", "/zones", query, accountID, nil, snap)
	if err != nil {
		return handleDegradedError(accountID, nil, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, z := range zones {
		if len(filter) > 0 && !filter[z.ID] {
			continue
		}
		if snap.AccountName == "" && strings.TrimSpace(z.Account.Name) != "" {
			snap.AccountName = strings.TrimSpace(z.Account.Name)
		}
		zName := redact.NormalizeDNSName(z.Name)
		zoneObs, err := c.buildZoneWithSettings(ctx, accountID, z, zName, snap)
		if err != nil {
			return err
		}
		snap.Zones = append(snap.Zones, zoneObs)
		if err := c.collectZoneDNS(ctx, accountID, z.ID, zName, key, snap); err != nil {
			return err
		}
		if err := c.collectZoneRulesets(ctx, accountID, z.ID, zName, key, snap); err != nil {
			return err
		}
		if err := c.collectZonePageRules(ctx, accountID, z.ID, zName, key, snap); err != nil {
			return err
		}
		if err := c.collectZoneLogpush(ctx, accountID, z.ID, zName, key, snap); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) buildZoneWithSettings(ctx context.Context, accountID string, z apiZone, zName string, snap *AccountSnapshot) (ZoneObservation, error) {
	acctName := snap.AccountName
	if acctName == "" {
		acctName = strings.TrimSpace(z.Account.Name)
	}
	devMode := z.DevelopmentMode > 0
	paused := z.Paused
	obs := ZoneObservation{
		AccountID:           accountID,
		ZoneID:              strings.TrimSpace(z.ID),
		ZoneName:            zName,
		Status:              strings.TrimSpace(z.Status),
		AccountName:         strPtrIfNonEmpty(acctName),
		Paused:              &paused,
		Type:                strPtrIfNonEmpty(z.Type),
		PlanName:            strPtrIfNonEmpty(z.Plan.Name),
		DevelopmentMode:     &devMode,
		NameServers:         normalizeHosts(z.NameServers),
		OriginalNameServers: normalizeHosts(z.OriginalNameServers),
		CorrelationAnchors:  sortedUnique([]string{"dns:" + zName, "zone:" + z.ID}),
	}
	zid := z.ID
	for _, setting := range []struct {
		op   string
		path string
		set  func(json.RawMessage)
	}{
		{"get_zone_ssl_setting", "/zones/" + url.PathEscape(z.ID) + "/settings/ssl", func(v json.RawMessage) { obs.TLSMode = strPtrIfNonEmpty(decodeSettingString(v)) }},
		{"get_zone_min_tls_setting", "/zones/" + url.PathEscape(z.ID) + "/settings/min_tls_version", func(v json.RawMessage) { obs.MinTLSVersion = strPtrIfNonEmpty(decodeSettingString(v)) }},
		{"get_zone_https_setting", "/zones/" + url.PathEscape(z.ID) + "/settings/always_use_https", func(v json.RawMessage) { obs.AlwaysUseHTTPS = decodeSettingBool(v) }},
	} {
		var res apiZoneSetting
		if err := c.getObject(ctx, setting.op, setting.path, &res); err != nil {
			if derr := handleDegradedError(accountID, &zid, snap, err); derr != nil {
				return ZoneObservation{}, derr
			}
			continue
		}
		setting.set(res.Value)
	}
	return obs, nil
}

func (c *Client) collectZoneDNS(ctx context.Context, accountID, zoneID, zoneName string, key redact.Key, snap *AccountSnapshot) error {
	zid := zoneID
	records, truncated, err := getPaginatedList[apiDNSRecord](c, ctx, "list_dns_records", "/zones/"+url.PathEscape(zoneID)+"/dns_records", nil, accountID, &zid, snap)
	if err != nil {
		return handleDegradedError(accountID, &zid, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, rec := range records {
		obs, err := buildDNSRecordObs(accountID, zoneID, zoneName, FixtureDNSRecord{
			ID:         rec.ID,
			Name:       rec.Name,
			Type:       rec.Type,
			Proxied:    rec.Proxied,
			Proxiable:  &rec.Proxiable,
			Content:    rec.Content,
			TTLSeconds: &rec.TTL,
			Priority:   rec.Priority,
			Comment:    strPtrIfNonEmpty(rec.Comment),
			Tags:       rec.Tags,
		}, key)
		if err != nil {
			return err
		}
		snap.DNSRecords = append(snap.DNSRecords, obs)
	}
	return nil
}

func (c *Client) collectZoneRulesets(ctx context.Context, accountID, zoneID, zoneName string, key redact.Key, snap *AccountSnapshot) error {
	zid := zoneID
	summaries, truncated, err := getPaginatedList[apiRulesetSummary](c, ctx, "list_zone_rulesets", "/zones/"+url.PathEscape(zoneID)+"/rulesets", nil, accountID, &zid, snap)
	if err != nil {
		return handleDegradedError(accountID, &zid, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, rs := range summaries {
		isWAF := rs.Phase == "http_request_firewall_managed" || rs.Phase == "http_request_firewall_custom" || rs.Phase == "http_ratelimit"
		isEdge := rs.Phase == "http_request_origin" || rs.Phase == "http_request_late_transform"
		if !isWAF && !isEdge {
			continue
		}
		var detail apiRulesetDetail
		if err := c.getObject(ctx, "get_zone_ruleset", "/zones/"+url.PathEscape(zoneID)+"/rulesets/"+url.PathEscape(rs.ID), &detail); err != nil {
			if derr := handleDegradedError(accountID, &zid, snap, err); derr != nil {
				return derr
			}
			continue
		}
		if detail.ID == "" {
			detail.ID = rs.ID
		}
		if detail.Name == "" {
			detail.Name = rs.Name
		}
		if detail.Kind == "" {
			detail.Kind = rs.Kind
		}
		if detail.Phase == "" {
			detail.Phase = rs.Phase
		}
		if isWAF {
			obs, err := buildWAFRulesetFromAPI(accountID, zoneID, zoneName, detail, key)
			if err != nil {
				return err
			}
			snap.WAFRulesets = append(snap.WAFRulesets, obs)
			continue
		}
		rules, err := buildEdgeRulesFromAPI(accountID, zoneID, zoneName, detail, key)
		if err != nil {
			return err
		}
		snap.EdgeRules = append(snap.EdgeRules, rules...)
	}
	return nil
}

func (c *Client) collectZonePageRules(ctx context.Context, accountID, zoneID, zoneName string, key redact.Key, snap *AccountSnapshot) error {
	zid := zoneID
	rules, truncated, err := getPaginatedList[apiPageRule](c, ctx, "list_zone_pagerules", "/zones/"+url.PathEscape(zoneID)+"/pagerules", nil, accountID, &zid, snap)
	if err != nil {
		return handleDegradedError(accountID, &zid, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, pr := range rules {
		obs, err := buildPageRuleFromAPI(accountID, zoneID, zoneName, pr, key)
		if err != nil {
			return err
		}
		snap.EdgeRules = append(snap.EdgeRules, obs)
	}
	return nil
}

func (c *Client) collectZoneLogpush(ctx context.Context, accountID, zoneID, zoneName string, key redact.Key, snap *AccountSnapshot) error {
	zid := zoneID
	jobs, truncated, err := getPaginatedList[apiLogpushJob](c, ctx, "list_zone_logpush_jobs", "/zones/"+url.PathEscape(zoneID)+"/logpush/jobs", nil, accountID, &zid, snap)
	if err != nil {
		return handleDegradedError(accountID, &zid, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, j := range jobs {
		obs, err := buildLogpushObs(accountID, &zid, strPtrIfNonEmpty(zoneName), toFixtureLogpush(j), key)
		if err != nil {
			return err
		}
		snap.LogpushJobs = append(snap.LogpushJobs, obs)
	}
	return nil
}
