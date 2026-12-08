// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"time"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
)

const (
	// DefaultBaseURL is the production Cloudflare REST API v4 base URL.
	DefaultBaseURL = "https://api.cloudflare.com/client/v4"
	// CollectorKind is the collector kind handled by this package.
	CollectorKind = "cloudflare"
	// SourceSystem is the source_system value stamped on all emitted facts.
	SourceSystem = "cloudflare"
	// SchemaVersionV1 is the schema version emitted for all cloudflare_* facts.
	SchemaVersionV1 = "1.0.0"

	// DefaultPerPage is the Cloudflare API v4 page size bound (capped at 50
	// because /zones and /zones/{id}/rulesets reject per_page > 50 with HTTP 400).
	DefaultPerPage = 50
	// DefaultMaxPages bounds pagination depth per endpoint.
	DefaultMaxPages = 100
	// DefaultMaxRecords bounds total resource records per collection.
	DefaultMaxRecords = 5000
	// DefaultZoneConcurrency bounds parallel per-zone API fanout so large
	// enterprise accounts finish well inside claimTimeoutSeconds while staying
	// polite to Cloudflare REST API rate limits.
	DefaultZoneConcurrency = 8
	// MaxZoneConcurrency caps configured per-zone worker parallelism.
	MaxZoneConcurrency = 16
	// maxFixtureBytes caps offline fixture reads and API bodies at 32 MiB.
	maxFixtureBytes = 32 << 20
)

// CollectAccountRequest parameterizes one bounded account collection.
type CollectAccountRequest struct {
	AccountID    string
	AccountName  string
	ZoneIDs      []string
	RedactionKey redact.Key
}

// AccountProvider fetches bounded read-only Cloudflare metadata for an account.
type AccountProvider interface {
	CollectAccount(ctx context.Context, req CollectAccountRequest) (AccountSnapshot, error)
}

// AccountSnapshot holds the sanitized metadata collected for one Cloudflare account.
type AccountSnapshot struct {
	AccountID   string
	AccountName string
	ObservedAt  time.Time
	Partial     bool
	Zones       []ZoneObservation
	DNSRecords  []DNSRecordObservation
	WAFRulesets []WAFRulesetObservation
	EdgeRules   []EdgeRuleObservation
	Tunnels     []TunnelObservation
	AccessApps  []AccessAppObservation
	LogpushJobs []LogpushJobObservation
	Warnings    []WarningObservation
}

// ZoneObservation carries sanitized metadata for cloudflare_zone.
type ZoneObservation struct {
	AccountID           string
	ZoneID              string
	ZoneName            string
	Status              string
	AccountName         *string
	Paused              *bool
	Type                *string
	PlanName            *string
	DevelopmentMode     *bool
	NameServers         []string
	OriginalNameServers []string
	TLSMode             *string
	MinTLSVersion       *string
	AlwaysUseHTTPS      *bool
	CorrelationAnchors  []string
}

// DNSRecordObservation carries sanitized metadata for cloudflare_dns_record.
type DNSRecordObservation struct {
	AccountID            string
	ZoneID               string
	ZoneName             *string
	RecordID             string
	RecordName           string
	NormalizedRecordName string
	RecordType           string
	Proxied              bool
	Proxiable            *bool
	Target               *string
	NormalizedTarget     *string
	TargetFingerprint    *string
	TargetRedacted       bool
	TTLSeconds           *int64
	Priority             *int32
	Comment              *string
	Tags                 []string
	CorrelationAnchors   []string
}

// WAFRuleSummaryObservation carries redacted rule summary metadata inside WAFRuleset.
type WAFRuleSummaryObservation struct {
	RuleID                string
	Action                string
	Enabled               bool
	Ref                   *string
	Category              *string
	Description           *string
	ExpressionFingerprint *string
}

// WAFRulesetObservation carries sanitized metadata for cloudflare_waf_ruleset.
type WAFRulesetObservation struct {
	AccountID          string
	RulesetID          string
	Name               string
	Kind               string
	Phase              string
	ZoneID             *string
	ZoneName           *string
	Version            *string
	Enabled            *bool
	RuleCount          *int32
	EnabledRuleCount   *int32
	ActionCounts       map[string]int32
	ManagedRulesetRefs []string
	RuleSummaries      []WAFRuleSummaryObservation
	CorrelationAnchors []string
}

// EdgeRuleObservation carries sanitized metadata for cloudflare_edge_rule.
type EdgeRuleObservation struct {
	AccountID             string
	ZoneID                string
	ZoneName              *string
	RuleID                string
	RuleFamily            string
	Enabled               bool
	RulesetID             *string
	Phase                 *string
	Description           *string
	Action                *string
	Priority              *int32
	TargetHostnames       []string
	OriginHostOverride    *string
	OriginPortOverride    *int32
	ModifiedHeaderNames   []string
	ExpressionFingerprint *string
	CorrelationAnchors    []string
}

// TunnelObservation carries sanitized metadata for cloudflare_zero_trust_tunnel.
type TunnelObservation struct {
	AccountID          string
	TunnelID           string
	Name               string
	Status             string
	TunnelType         *string
	RemoteConfig       *bool
	ConnectionCount    *int32
	IngressHostnames   []string
	OriginServices     []string
	ConnectorVersions  []string
	CreatedAt          *string
	CorrelationAnchors []string
}

// AccessAppObservation carries sanitized metadata for cloudflare_access_app.
type AccessAppObservation struct {
	AccountID              string
	AppID                  string
	Name                   string
	AppType                string
	Domain                 *string
	SelfHostedDomains      []string
	SessionDuration        *string
	AllowedIDPCount        *int32
	PolicyCount            *int32
	ServiceAuthEnabled     *bool
	AutoRedirectToIdentity *bool
	CorrelationAnchors     []string
}

// LogpushJobObservation carries sanitized metadata for cloudflare_logpush_job.
type LogpushJobObservation struct {
	AccountID              string
	JobID                  string
	Dataset                string
	Enabled                bool
	DestinationScheme      string
	ZoneID                 *string
	ZoneName               *string
	Name                   *string
	DestinationHost        *string
	DestinationBucket      *string
	DestinationPathPrefix  *string
	DestinationFingerprint *string
	Frequency              *string
	Kind                   *string
	LastCompleteAt         *string
	LastErrorAt            *string
	CorrelationAnchors     []string
}

// WarningObservation carries structured partial-collection metadata for cloudflare_collection_warning.
type WarningObservation struct {
	AccountID   string
	WarningKind string
	Outcome     string
	ZoneID      *string
	Endpoint    *string
	HTTPStatus  *int32
	Reason      *string
	Retryable   *bool
	HiddenCount *int64
}
