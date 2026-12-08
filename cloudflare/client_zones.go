// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"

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
	selected := make([]apiZone, 0, len(zones))
	for _, z := range zones {
		if len(filter) > 0 && !filter[z.ID] {
			continue
		}
		if snap.AccountName == "" && strings.TrimSpace(z.Account.Name) != "" {
			snap.AccountName = strings.TrimSpace(z.Account.Name)
		}
		selected = append(selected, z)
	}
	if len(selected) == 0 {
		return nil
	}
	workers := c.zoneConcurrency
	if workers <= 0 {
		workers = DefaultZoneConcurrency
	}
	if workers > len(selected) {
		workers = len(selected)
	}
	results := make([]AccountSnapshot, len(selected))
	errs := make([]error, len(selected))

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, len(selected))
	for i := range selected {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if workCtx.Err() != nil {
					return
				}
				slot := AccountSnapshot{AccountName: snap.AccountName}
				if err := c.collectOneZone(workCtx, accountID, selected[idx], key, &slot); err != nil {
					errs[idx] = err
					cancel()
					return
				}
				results[idx] = slot
			}
		}()
	}
	wg.Wait()

	var firstCanceled error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if !errors.Is(err, context.Canceled) {
			return err
		}
		if firstCanceled == nil {
			firstCanceled = err
		}
	}
	if firstCanceled != nil {
		return firstCanceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, slot := range results {
		if slot.Partial {
			snap.Partial = true
		}
		snap.Zones = append(snap.Zones, slot.Zones...)
		snap.DNSRecords = append(snap.DNSRecords, slot.DNSRecords...)
		snap.WAFRulesets = append(snap.WAFRulesets, slot.WAFRulesets...)
		snap.EdgeRules = append(snap.EdgeRules, slot.EdgeRules...)
		snap.LogpushJobs = append(snap.LogpushJobs, slot.LogpushJobs...)
		snap.Warnings = append(snap.Warnings, slot.Warnings...)
	}
	return nil
}

func (c *Client) collectOneZone(ctx context.Context, accountID string, z apiZone, key redact.Key, slot *AccountSnapshot) error {
	zName := redact.NormalizeDNSName(z.Name)
	zoneObs, err := c.buildZoneWithSettings(ctx, accountID, z, zName, slot)
	if err != nil {
		return err
	}
	slot.Zones = append(slot.Zones, zoneObs)
	if err := c.collectZoneDNS(ctx, accountID, z.ID, zName, key, slot); err != nil {
		return err
	}
	if err := c.collectZoneRulesets(ctx, accountID, z.ID, zName, key, slot); err != nil {
		return err
	}
	if err := c.collectZonePageRules(ctx, accountID, z.ID, zName, key, slot); err != nil {
		return err
	}
	return c.collectZoneLogpush(ctx, accountID, z.ID, zName, key, slot)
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
	var settings []apiZoneSetting
	if err := c.getObject(ctx, "list_zone_settings", "/zones/"+url.PathEscape(z.ID)+"/settings", &settings); err != nil {
		if derr := handleDegradedError(accountID, &zid, snap, err); derr != nil {
			return ZoneObservation{}, derr
		}
		return obs, nil
	}
	for _, setting := range settings {
		switch strings.ToLower(strings.TrimSpace(setting.ID)) {
		case "ssl":
			obs.TLSMode = strPtrIfNonEmpty(decodeSettingString(setting.Value))
		case "min_tls_version":
			obs.MinTLSVersion = strPtrIfNonEmpty(decodeSettingString(setting.Value))
		case "always_use_https":
			obs.AlwaysUseHTTPS = decodeSettingBool(setting.Value)
		}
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
