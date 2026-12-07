// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"encoding/json"
	"strings"
)

type apiEnvelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *apiResultInfo  `json:"result_info,omitempty"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type apiResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
	Cursors    *struct {
		After string `json:"after"`
	} `json:"cursors,omitempty"`
}

type apiZone struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Status              string   `json:"status"`
	Paused              bool     `json:"paused"`
	Type                string   `json:"type"`
	DevelopmentMode     int      `json:"development_mode"`
	NameServers         []string `json:"name_servers"`
	OriginalNameServers []string `json:"original_name_servers"`
	Account             struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"account"`
	Plan struct {
		Name string `json:"name"`
	} `json:"plan"`
}

type apiZoneSetting struct {
	ID    string          `json:"id"`
	Value json.RawMessage `json:"value"`
}

type apiDNSRecord struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Content   string   `json:"content"`
	Proxied   bool     `json:"proxied"`
	Proxiable bool     `json:"proxiable"`
	TTL       int64    `json:"ttl"`
	Priority  *int32   `json:"priority,omitempty"`
	Comment   string   `json:"comment,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

type apiRulesetSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Phase   string `json:"phase"`
	Version string `json:"version"`
}

type apiRulesetDetail struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Kind    string           `json:"kind"`
	Phase   string           `json:"phase"`
	Version string           `json:"version"`
	Rules   []apiRulesetRule `json:"rules"`
}

type apiRulesetRule struct {
	ID               string   `json:"id"`
	Ref              string   `json:"ref"`
	Action           string   `json:"action"`
	Enabled          bool     `json:"enabled"`
	Description      string   `json:"description"`
	Expression       string   `json:"expression"`
	Categories       []string `json:"categories"`
	ActionParameters struct {
		ID     string `json:"id"`
		Origin *struct {
			Host string `json:"host"`
			Port *int32 `json:"port"`
		} `json:"origin"`
		Headers map[string]json.RawMessage `json:"headers"`
	} `json:"action_parameters"`
}

type apiPageRule struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Priority int32  `json:"priority"`
	Targets  []struct {
		Target     string `json:"target"`
		Constraint struct {
			Operator string `json:"operator"`
			Value    string `json:"value"`
		} `json:"constraint"`
	} `json:"targets"`
	Actions []struct {
		ID string `json:"id"`
	} `json:"actions"`
}

type apiTunnel struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	TunnelType   string `json:"tun_type"`
	RemoteConfig *bool  `json:"remote_config"`
	CreatedAt    string `json:"created_at"`
	Connections  []struct {
		ClientVersion string `json:"client_version"`
	} `json:"connections"`
}

type apiTunnelConfig struct {
	Config struct {
		Ingress []struct {
			Hostname string `json:"hostname"`
			Service  string `json:"service"`
		} `json:"ingress"`
	} `json:"config"`
}

type apiAccessApp struct {
	ID                     string            `json:"id"`
	Name                   string            `json:"name"`
	Type                   string            `json:"type"`
	Domain                 string            `json:"domain"`
	SelfHostedDomains      []string          `json:"self_hosted_domains"`
	SessionDuration        string            `json:"session_duration"`
	AllowedIDPs            []json.RawMessage `json:"allowed_idps"`
	AutoRedirectToIdentity *bool             `json:"auto_redirect_to_identity"`
	Policies               []struct {
		Decision string `json:"decision"`
	} `json:"policies"`
}

type apiLogpushJob struct {
	ID              json.RawMessage `json:"id"`
	Name            string          `json:"name"`
	Dataset         string          `json:"dataset"`
	Enabled         bool            `json:"enabled"`
	DestinationConf string          `json:"destination_conf"`
	Frequency       string          `json:"frequency"`
	Kind            string          `json:"kind"`
	LastComplete    string          `json:"last_complete"`
	LastError       string          `json:"last_error"`
}

func decodeAPIID(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		return strings.TrimSpace(asStr)
	}
	return strings.Trim(trimmed, `"`)
}

func decodeSettingString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

func decodeSettingBool(raw json.RawMessage) *bool {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return &b
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "on", "true":
			v := true
			return &v
		case "off", "false":
			v := false
			return &v
		}
	}
	return nil
}
