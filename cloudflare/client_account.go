// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"net/url"
	"strings"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

func (c *Client) collectTunnels(ctx context.Context, accountID string, snap *AccountSnapshot) error {
	tunnels, truncated, err := getPaginatedList[apiTunnel](c, ctx, "list_tunnels", "/accounts/"+url.PathEscape(accountID)+"/cfd_tunnel", nil, accountID, nil, snap)
	if err != nil {
		return handleDegradedError(accountID, nil, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, tun := range tunnels {
		var ingressHosts []string
		var originServices []string
		if tun.RemoteConfig == nil || *tun.RemoteConfig {
			var cfg apiTunnelConfig
			err := c.getObject(ctx, "get_tunnel_config", "/accounts/"+url.PathEscape(accountID)+"/cfd_tunnel/"+url.PathEscape(tun.ID)+"/configurations", &cfg)
			if err != nil {
				if derr := handleDegradedError(accountID, nil, snap, err); derr != nil {
					return derr
				}
			} else {
				for _, ing := range cfg.Config.Ingress {
					if h := redact.NormalizeDNSName(ing.Hostname); h != "" {
						ingressHosts = append(ingressHosts, h)
					}
					if svc := redact.SanitizeOriginService(ing.Service); svc != "" {
						originServices = append(originServices, svc)
					}
				}
			}
		}
		connCount := clampInt32(len(tun.Connections))
		var versions []string
		for _, conn := range tun.Connections {
			if v := strings.TrimSpace(conn.ClientVersion); v != "" {
				versions = append(versions, v)
			}
		}
		snap.Tunnels = append(snap.Tunnels, buildTunnelObs(accountID, FixtureTunnel{
			ID:                tun.ID,
			Name:              tun.Name,
			Status:            tun.Status,
			TunnelType:        strPtrIfNonEmpty(tun.TunnelType),
			RemoteConfig:      tun.RemoteConfig,
			ConnectionCount:   &connCount,
			IngressHostnames:  ingressHosts,
			OriginServices:    originServices,
			ConnectorVersions: versions,
			CreatedAt:         strPtrIfNonEmpty(tun.CreatedAt),
		}))
	}
	return nil
}

func (c *Client) collectAccessApps(ctx context.Context, accountID string, snap *AccountSnapshot) error {
	apps, truncated, err := getPaginatedList[apiAccessApp](c, ctx, "list_access_apps", "/accounts/"+url.PathEscape(accountID)+"/access/apps", nil, accountID, nil, snap)
	if err != nil {
		return handleDegradedError(accountID, nil, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, app := range apps {
		idpCount := clampInt32(len(app.AllowedIDPs))
		policyCount := clampInt32(len(app.Policies))
		serviceAuth := false
		for _, p := range app.Policies {
			d := strings.ToLower(strings.TrimSpace(p.Decision))
			if d == "non_identity" || d == "service_auth" {
				serviceAuth = true
				break
			}
		}
		var serviceAuthPtr *bool
		if len(app.Policies) > 0 {
			serviceAuthPtr = &serviceAuth
		}
		snap.AccessApps = append(snap.AccessApps, buildAccessAppObs(accountID, FixtureApp{
			ID:                     app.ID,
			Name:                   app.Name,
			Type:                   app.Type,
			Domain:                 strPtrIfNonEmpty(app.Domain),
			SelfHostedDomains:      app.SelfHostedDomains,
			SessionDuration:        strPtrIfNonEmpty(app.SessionDuration),
			AllowedIDPCount:        &idpCount,
			PolicyCount:            &policyCount,
			ServiceAuthEnabled:     serviceAuthPtr,
			AutoRedirectToIdentity: app.AutoRedirectToIdentity,
		}))
	}
	return nil
}

func (c *Client) collectAccountLogpush(ctx context.Context, accountID string, key redact.Key, snap *AccountSnapshot) error {
	jobs, truncated, err := getPaginatedList[apiLogpushJob](c, ctx, "list_account_logpush_jobs", "/accounts/"+url.PathEscape(accountID)+"/logpush/jobs", nil, accountID, nil, snap)
	if err != nil {
		return handleDegradedError(accountID, nil, snap, err)
	}
	if truncated {
		snap.Partial = true
	}
	for _, j := range jobs {
		obs, err := buildLogpushObs(accountID, nil, nil, toFixtureLogpush(j), key)
		if err != nil {
			return err
		}
		snap.LogpushJobs = append(snap.LogpushJobs, obs)
	}
	return nil
}

func toFixtureLogpush(j apiLogpushJob) FixtureLogpush {
	return FixtureLogpush{
		ID:              decodeAPIID(j.ID),
		Dataset:         j.Dataset,
		Enabled:         j.Enabled,
		Name:            strPtrIfNonEmpty(j.Name),
		DestinationConf: j.DestinationConf,
		Frequency:       strPtrIfNonEmpty(j.Frequency),
		Kind:            strPtrIfNonEmpty(j.Kind),
		LastCompleteAt:  strPtrIfNonEmpty(j.LastComplete),
		LastErrorAt:     strPtrIfNonEmpty(j.LastError),
	}
}
