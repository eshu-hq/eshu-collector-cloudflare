// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"math"
	"sort"
	"strings"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

func buildTunnelObs(accountID string, tun FixtureTunnel) TunnelObservation {
	sanitizedServices := make([]string, 0, len(tun.OriginServices))
	for _, svc := range tun.OriginServices {
		if cleaned := redact.SanitizeOriginService(svc); cleaned != "" {
			sanitizedServices = append(sanitizedServices, cleaned)
		}
	}
	hosts := normalizeHosts(tun.IngressHostnames)
	anchors := []string{"tunnel:" + tun.ID}
	for _, h := range hosts {
		anchors = append(anchors, "hostname:"+h)
	}
	return TunnelObservation{
		AccountID:          accountID,
		TunnelID:           tun.ID,
		Name:               tun.Name,
		Status:             tun.Status,
		TunnelType:         tun.TunnelType,
		RemoteConfig:       tun.RemoteConfig,
		ConnectionCount:    tun.ConnectionCount,
		IngressHostnames:   hosts,
		OriginServices:     sortedUnique(sanitizedServices),
		ConnectorVersions:  sortedUnique(tun.ConnectorVersions),
		CreatedAt:          tun.CreatedAt,
		CorrelationAnchors: sortedUnique(anchors),
	}
}

func buildAccessAppObs(accountID string, app FixtureApp) AccessAppObservation {
	var domain *string
	if app.Domain != nil {
		if norm := redact.NormalizeDNSName(*app.Domain); norm != "" {
			domain = &norm
		}
	}
	selfHosted := normalizeHosts(app.SelfHostedDomains)
	anchors := []string{"app:" + app.ID}
	if domain != nil {
		anchors = append(anchors, "hostname:"+*domain)
	}
	for _, h := range selfHosted {
		anchors = append(anchors, "hostname:"+h)
	}
	return AccessAppObservation{
		AccountID:              accountID,
		AppID:                  app.ID,
		Name:                   app.Name,
		AppType:                app.Type,
		Domain:                 domain,
		SelfHostedDomains:      selfHosted,
		SessionDuration:        app.SessionDuration,
		AllowedIDPCount:        app.AllowedIDPCount,
		PolicyCount:            app.PolicyCount,
		ServiceAuthEnabled:     app.ServiceAuthEnabled,
		AutoRedirectToIdentity: app.AutoRedirectToIdentity,
		CorrelationAnchors:     sortedUnique(anchors),
	}
}

func buildLogpushObs(accountID string, zoneID, zoneName *string, lp FixtureLogpush, key redact.Key) (LogpushJobObservation, error) {
	dest, err := redact.SanitizeLogpushDestination(lp.DestinationConf, key)
	if err != nil {
		return LogpushJobObservation{}, err
	}
	var anchors []string
	if dest.Bucket != nil {
		anchors = append(anchors, dest.Scheme+":"+*dest.Bucket)
	} else if dest.Host != nil {
		anchors = append(anchors, dest.Scheme+":"+*dest.Host)
	}
	if zoneID != nil && *zoneID != "" {
		anchors = append(anchors, "zone:"+*zoneID)
	}
	return LogpushJobObservation{
		AccountID:              accountID,
		JobID:                  strings.TrimSpace(lp.ID),
		Dataset:                strings.TrimSpace(lp.Dataset),
		Enabled:                lp.Enabled,
		DestinationScheme:      dest.Scheme,
		ZoneID:                 zoneID,
		ZoneName:               zoneName,
		Name:                   lp.Name,
		DestinationHost:        dest.Host,
		DestinationBucket:      dest.Bucket,
		DestinationPathPrefix:  dest.PathPrefix,
		DestinationFingerprint: strPtrIfNonEmpty(dest.Fingerprint),
		Frequency:              lp.Frequency,
		Kind:                   lp.Kind,
		LastCompleteAt:         lp.LastCompleteAt,
		LastErrorAt:            lp.LastErrorAt,
		CorrelationAnchors:     sortedUnique(anchors),
	}, nil
}

func safeDescription(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || redact.LooksSecretLike(trimmed) {
		return nil
	}
	return &trimmed
}

func safePtrDescription(p *string) *string {
	if p == nil {
		return nil
	}
	return safeDescription(*p)
}

func makeZoneFilter(ids []string) map[string]bool {
	if len(ids) == 0 {
		return nil
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			out[trimmed] = true
		}
	}
	return out
}

func strPtrIfNonEmpty(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func strPtrIfNonEmptyPtr(p *string) *string {
	if p == nil {
		return nil
	}
	return strPtrIfNonEmpty(*p)
}

func normalizeHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if norm := redact.NormalizeDNSName(h); norm != "" {
			out = append(out, norm)
		}
	}
	return sortedUnique(out)
}

func sortedUnique(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func nonEmptyCountMap(m map[string]int32) map[string]int32 {
	if len(m) == 0 {
		return nil
	}
	return m
}

func clampInt32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n)
}
