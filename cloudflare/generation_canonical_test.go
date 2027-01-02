// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/factschema"
)

func TestGenerationCanonicalDualEmissionDecodesAllCloudKinds(t *testing.T) {
	t.Parallel()

	provider := loadTestFixtureProvider(t)
	snap, err := provider.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-example-001",
		RedactionKey: testRedactionKey(t),
	})
	if err != nil {
		t.Fatalf("CollectAccount() error = %v", err)
	}
	// Exercise disabled WAF/Logpush and warning canonical paths too.
	disabled := false
	httpStatus := int32(403)
	hidden := int64(2)
	retryable := false
	endpoint := "/accounts/acct-example-001/access/apps"
	reason := "forbidden"
	zoneID := "zone-example-001"
	snap.WAFRulesets = append(snap.WAFRulesets, WAFRulesetObservation{
		AccountID: "acct-example-001",
		RulesetID: "rs-disabled-001",
		Name:      "Disabled Account WAF",
		Kind:      "root",
		Phase:     "http_request_firewall_custom",
		Enabled:   &disabled,
	})
	snap.LogpushJobs = append(snap.LogpushJobs, LogpushJobObservation{
		AccountID:         "acct-example-001",
		JobID:             "lp-disabled-001",
		Dataset:           "audit_logs",
		Enabled:           false,
		DestinationScheme: "r2",
		LastErrorAt:       ptrStr("2026-12-07T11:50:00Z"),
	})
	snap.Warnings = append(snap.Warnings, WarningObservation{
		AccountID:   "acct-example-001",
		WarningKind: "permission_denied",
		Outcome:     "permission_hidden",
		ZoneID:      &zoneID,
		Endpoint:    &endpoint,
		HTTPStatus:  &httpStatus,
		Reason:      &reason,
		Retryable:   &retryable,
		HiddenCount: &hidden,
	})

	observed := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	gen, err := NewGeneration(testBoundary(observed))
	if err != nil {
		t.Fatalf("NewGeneration() error = %v", err)
	}
	if err := gen.AddAccountSnapshot(snap); err != nil {
		t.Fatalf("AddAccountSnapshot() error = %v", err)
	}
	envs, err := gen.Build()
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	legacyCount := make(map[string]int)
	canonicalResourceTypes := make(map[string]int)
	canonicalNormalizedIDs := make(map[string]string)
	canonicalDNSCount := 0
	canonicalWarningCount := 0
	seenStableKeys := make(map[string]struct{}, len(envs))

	for _, env := range envs {
		if _, dup := seenStableKeys[env.StableFactKey]; dup {
			t.Fatalf("duplicate StableFactKey %q", env.StableFactKey)
		}
		seenStableKeys[env.StableFactKey] = struct{}{}

		fsEnv := factschema.Envelope{
			FactKind:      env.FactKind,
			SchemaVersion: env.SchemaVersion,
			Payload:       env.Payload,
		}
		switch env.FactKind {
		case factschema.FactKindCloudResource:
			if !strings.HasPrefix(env.StableFactKey, "cloud:resource:cloudflare:") {
				t.Errorf("cloud.resource stable key %q missing canonical prefix", env.StableFactKey)
			}
			got, err := factschema.DecodeCloudResource(fsEnv)
			if err != nil {
				t.Fatalf("DecodeCloudResource(%s) error = %v", env.StableFactKey, err)
			}
			if got.Provider != SourceSystem {
				t.Errorf("cloud.resource provider = %q, want %q", got.Provider, SourceSystem)
			}
			if got.Region == nil || *got.Region != cloudRegionGlobal {
				t.Errorf("cloud.resource region = %v, want %q", got.Region, cloudRegionGlobal)
			}
			if got.NormalizedResourceID == nil || !strings.HasPrefix(*got.NormalizedResourceID, "cloudflare:") {
				t.Errorf("cloud.resource normalized_resource_id = %v, want cloudflare: prefix", got.NormalizedResourceID)
			} else {
				canonicalNormalizedIDs[env.StableFactKey] = *got.NormalizedResourceID
			}
			if got.CollectorInstanceID == nil || *got.CollectorInstanceID != "cf-primary" {
				t.Errorf("cloud.resource collector_instance_id = %v, want cf-primary", got.CollectorInstanceID)
			}
			canonicalResourceTypes[got.ResourceType]++

		case factschema.FactKindCloudDNSRecord:
			if !strings.HasPrefix(env.StableFactKey, "cloud:dns_record:cloudflare:") {
				t.Errorf("cloud.dns_record stable key %q missing canonical prefix", env.StableFactKey)
			}
			got, err := factschema.DecodeCloudDNSRecord(fsEnv)
			if err != nil {
				t.Fatalf("DecodeCloudDNSRecord(%s) error = %v", env.StableFactKey, err)
			}
			if got.Provider != SourceSystem {
				t.Errorf("cloud.dns_record provider = %q, want %q", got.Provider, SourceSystem)
			}
			if got.RecordName == nil || *got.RecordName == "" {
				t.Errorf("cloud.dns_record %s missing record_name", env.StableFactKey)
			}
			if got.RecordType == "TXT" {
				if len(got.Targets) != 0 {
					t.Errorf("redacted TXT cloud.dns_record leaked plaintext targets: %v", got.Targets)
				}
				if got.TargetRedacted == nil || !*got.TargetRedacted || len(got.TargetFingerprints) != 1 {
					t.Errorf("redacted TXT cloud.dns_record missing redaction metadata: redacted=%v fps=%v", got.TargetRedacted, got.TargetFingerprints)
				}
				if len(env.Redactions) != 1 || env.Redactions[0].Field != "payload.targets" {
					t.Errorf("redacted TXT cloud.dns_record redactions = %+v, want payload.targets", env.Redactions)
				}
			} else if len(got.Targets) != 1 {
				t.Errorf("non-redacted %s cloud.dns_record targets = %v, want 1 target", got.RecordType, got.Targets)
			}
			canonicalDNSCount++

		case factschema.FactKindCloudWarning:
			if !strings.HasPrefix(env.StableFactKey, "cloud:warning:cloudflare:") {
				t.Errorf("cloud.warning stable key %q missing canonical prefix", env.StableFactKey)
			}
			got, err := factschema.DecodeCloudWarning(fsEnv)
			if err != nil {
				t.Fatalf("DecodeCloudWarning(%s) error = %v", env.StableFactKey, err)
			}
			if got.Provider != SourceSystem || got.WarningKind != "permission_denied" || got.Outcome != "permission_hidden" {
				t.Errorf("DecodeCloudWarning() = %+v", got)
			}
			if got.HTTPStatus == nil || *got.HTTPStatus != 403 || got.HiddenCount == nil || *got.HiddenCount != 2 {
				t.Errorf("DecodeCloudWarning() status/hidden = %v/%v, want 403/2", got.HTTPStatus, got.HiddenCount)
			}
			canonicalWarningCount++

		default:
			if !strings.HasPrefix(env.StableFactKey, "cloudflare:") {
				t.Errorf("legacy %s stable key %q lost cloudflare: prefix", env.FactKind, env.StableFactKey)
			}
			legacyCount[env.FactKind]++
		}
	}

	for _, rtype := range []string{
		factschema.FactKindCloudflareZone,
		factschema.FactKindCloudflareWAFRuleset,
		factschema.FactKindCloudflareZeroTrustTunnel,
		factschema.FactKindCloudflareAccessApp,
		factschema.FactKindCloudflareLogpushJob,
	} {
		if canonicalResourceTypes[rtype] != legacyCount[rtype] || canonicalResourceTypes[rtype] == 0 {
			t.Errorf("canonical cloud.resource[%s] count = %d, legacy count = %d (want equal non-zero)",
				rtype, canonicalResourceTypes[rtype], legacyCount[rtype])
		}
	}
	if canonicalDNSCount != legacyCount[factschema.FactKindCloudflareDNSRecord] || canonicalDNSCount != 3 {
		t.Errorf("canonical cloud.dns_record count = %d, legacy = %d, want 3",
			canonicalDNSCount, legacyCount[factschema.FactKindCloudflareDNSRecord])
	}
	if canonicalWarningCount != legacyCount[factschema.FactKindCloudflareCollectionWarning] || canonicalWarningCount != 1 {
		t.Errorf("canonical cloud.warning count = %d, legacy = %d, want 1",
			canonicalWarningCount, legacyCount[factschema.FactKindCloudflareCollectionWarning])
	}
	if legacyCount[factschema.FactKindCloudflareEdgeRule] != 3 {
		t.Errorf("legacy cloudflare_edge_rule count = %d, want 3", legacyCount[factschema.FactKindCloudflareEdgeRule])
	}

	// Pin exact zone-scoped and account-scoped normalized_resource_id values.
	wantNormalized := map[string]string{
		"cloud:resource:cloudflare:acct-example-001:cloudflare_waf_ruleset:account:rs-disabled-001":             "cloudflare:acct-example-001:global:cloudflare_waf_ruleset:account:rs-disabled-001",
		"cloud:resource:cloudflare:acct-example-001:cloudflare_logpush_job:account:lp-disabled-001":             "cloudflare:acct-example-001:global:cloudflare_logpush_job:account:lp-disabled-001",
		"cloud:resource:cloudflare:acct-example-001:cloudflare_waf_ruleset:zone-example-001:rs-waf-custom-002":  "cloudflare:acct-example-001:global:cloudflare_waf_ruleset:zone-example-001:rs-waf-custom-002",
		"cloud:resource:cloudflare:acct-example-001:cloudflare_waf_ruleset:zone-example-001:rs-waf-managed-001": "cloudflare:acct-example-001:global:cloudflare_waf_ruleset:zone-example-001:rs-waf-managed-001",
		"cloud:resource:cloudflare:acct-example-001:cloudflare_logpush_job:zone-example-001:8001":               "cloudflare:acct-example-001:global:cloudflare_logpush_job:zone-example-001:8001",
	}
	for stableKey, wantID := range wantNormalized {
		if gotID := canonicalNormalizedIDs[stableKey]; gotID != wantID {
			t.Errorf("normalized_resource_id[%q] = %q, want %q", stableKey, gotID, wantID)
		}
	}
}

func TestScopedNormalizedResourceIDsAvoidSameIDCollisions(t *testing.T) {
	t.Parallel()

	zoneA := "zone-alpha"
	zoneB := "zone-beta"
	observed := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	gen, err := NewGeneration(testBoundary(observed))
	if err != nil {
		t.Fatalf("NewGeneration() error = %v", err)
	}
	err = gen.AddAccountSnapshot(AccountSnapshot{
		AccountID: "acct-collision",
		WAFRulesets: []WAFRulesetObservation{
			{AccountID: "acct-collision", RulesetID: "shared-id", Name: "Account WAF", Kind: "root", Phase: "http_request_firewall_custom"},
			{AccountID: "acct-collision", ZoneID: &zoneA, RulesetID: "shared-id", Name: "Zone A WAF", Kind: "zone", Phase: "http_request_firewall_custom"},
			{AccountID: "acct-collision", ZoneID: &zoneB, RulesetID: "shared-id", Name: "Zone B WAF", Kind: "zone", Phase: "http_request_firewall_custom"},
		},
		LogpushJobs: []LogpushJobObservation{
			{AccountID: "acct-collision", JobID: "shared-job", Dataset: "audit_logs", Enabled: true, DestinationScheme: "r2"},
			{AccountID: "acct-collision", ZoneID: &zoneA, JobID: "shared-job", Dataset: "http_requests", Enabled: true, DestinationScheme: "s3"},
		},
	})
	if err != nil {
		t.Fatalf("AddAccountSnapshot() error = %v", err)
	}
	envs, err := gen.Build()
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	gotIDs := make(map[string]string)
	for _, env := range envs {
		if env.FactKind != factschema.FactKindCloudResource {
			continue
		}
		got, err := factschema.DecodeCloudResource(factschema.Envelope{
			FactKind:      env.FactKind,
			SchemaVersion: env.SchemaVersion,
			Payload:       env.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeCloudResource(%s) error = %v", env.StableFactKey, err)
		}
		if got.NormalizedResourceID == nil {
			t.Fatalf("cloud.resource %s missing normalized_resource_id", env.StableFactKey)
		}
		if prevKey, dup := gotIDs[*got.NormalizedResourceID]; dup {
			t.Fatalf("collision on normalized_resource_id %q between %q and %q", *got.NormalizedResourceID, prevKey, env.StableFactKey)
		}
		gotIDs[*got.NormalizedResourceID] = env.StableFactKey
	}

	wantIDs := []string{
		"cloudflare:acct-collision:global:cloudflare_waf_ruleset:account:shared-id",
		"cloudflare:acct-collision:global:cloudflare_waf_ruleset:zone-alpha:shared-id",
		"cloudflare:acct-collision:global:cloudflare_waf_ruleset:zone-beta:shared-id",
		"cloudflare:acct-collision:global:cloudflare_logpush_job:account:shared-job",
		"cloudflare:acct-collision:global:cloudflare_logpush_job:zone-alpha:shared-job",
	}
	for _, want := range wantIDs {
		if _, ok := gotIDs[want]; !ok {
			t.Errorf("missing expected scoped normalized_resource_id %q (got keys: %v)", want, gotIDs)
		}
	}
}
