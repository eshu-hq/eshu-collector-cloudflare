// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	"gopkg.in/yaml.v3"
)

var conformanceObservedAt = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// reducerPhaseForKind maps each Cloudflare and canonical cloud.* fact kind to
// its core reducer_domain from eshu-hq/eshu specs/fact-kind-registry.v1.yaml
// (families.cloudflare and families.cloud).
func reducerPhaseForKind(kind string) string {
	switch kind {
	case factschema.FactKindCloudflareDNSRecord, factschema.FactKindCloudDNSRecord:
		return "dns_record_materialization"
	case factschema.FactKindCloudResource, factschema.FactKindCloudWarning:
		return "multi_cloud_runtime_drift"
	default:
		return "cloudflare_resource_materialization"
	}
}

func conformanceInputs(t *testing.T) (conformance.Manifest, *conformance.CoreFactContext, []string, map[string]json.RawMessage) {
	t.Helper()

	var manifest conformance.Manifest
	if err := yaml.Unmarshal(collector.ManifestYAML, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(ManifestYAML) error = %v", err)
	}

	reserved := make([]string, 0, len(manifest.Spec.EmittedFacts))
	auths := make([]conformance.CoreFactAuthorization, 0, len(manifest.Spec.EmittedFacts))
	schemas := make(map[string]json.RawMessage, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		schema, ok := fixturepack.SchemaFor(family.Kind)
		if !ok {
			t.Fatalf("fixturepack missing schema for %q", family.Kind)
		}
		schemas[family.Kind] = schema
		reserved = append(reserved, family.Kind)
		auths = append(auths, conformance.CoreFactAuthorization{
			Kind:             family.Kind,
			Emissions:        []conformance.CoreFactEmission{{CollectorKind: CollectorKind, SchemaVersions: family.SchemaVersions}},
			ReducerPhases:    []string{reducerPhaseForKind(family.Kind)},
			PayloadSchemaRef: family.Kind,
		})
	}
	coreFacts := &conformance.CoreFactContext{
		ComponentID:      manifest.Metadata.ID,
		ComponentVersion: manifest.Metadata.Version,
		Facts:            auths,
	}
	return manifest, coreFacts, reserved, schemas
}

func newConformanceAPIServer(t *testing.T, denyAccessApps bool) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id":                    "zone-example-001",
					"name":                  "example.com",
					"status":                "active",
					"paused":                false,
					"type":                  "full",
					"development_mode":      0,
					"name_servers":          []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"},
					"original_name_servers": []string{"ns1.legacy-dns.example.net"},
					"account":               map[string]any{"id": "acct-example-001", "name": "Example Edge Account"},
					"plan":                  map[string]any{"name": "Enterprise"},
				}},
				"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 1, "total_count": 1},
			})
		case "/zones/zone-example-001/settings":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "ssl", "value": "strict"},
					{"id": "min_tls_version", "value": "1.2"},
					{"id": "always_use_https", "value": "on"},
				},
			})
		case "/zones/zone-example-001/dns_records":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{
						"id": "rec-cname-001", "name": "app.example.com.", "type": "CNAME",
						"proxied": true, "proxiable": true,
						"content": "example-alb-123456.us-east-1.elb.amazonaws.com.", "ttl": 1,
						"tags": []string{"env:prod", "edge:public"},
					},
					{
						"id": "rec-a-002", "name": "direct.example.com", "type": "A",
						"proxied": false, "proxiable": true,
						"content": "198.51.100.10", "ttl": 300,
					},
					{
						"id": "rec-txt-003", "name": "_verify.example.com", "type": "TXT",
						"proxied": false, "proxiable": false,
						"content": "eshu-synthetic-verification-record", "ttl": 300,
					},
				},
				"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 1, "total_count": 3},
			})
		case "/zones/zone-example-001/rulesets":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rs-waf-managed-001", "name": "Managed WAF Baseline", "kind": "zone", "phase": "http_request_firewall_managed", "version": "1"},
					{"id": "rs-waf-custom-002", "name": "Custom Admin Guard", "kind": "zone", "phase": "http_request_firewall_custom", "version": "3"},
					{"id": "rs-origin-001", "name": "Origin API Route", "kind": "zone", "phase": "http_request_origin", "version": "1"},
					{"id": "rs-transform-001", "name": "Transform Edge Headers", "kind": "zone", "phase": "http_request_late_transform", "version": "1"},
				},
				"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 1, "total_count": 4},
			})
		case "/zones/zone-example-001/rulesets/rs-waf-managed-001":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-waf-managed-001", "name": "Managed WAF Baseline", "kind": "zone", "phase": "http_request_firewall_managed", "version": "1",
					"rules": []map[string]any{{
						"id": "waf-rule-exec-001", "ref": "cf-managed-owasp", "action": "execute", "enabled": true,
						"description":       "Execute Cloudflare Managed Ruleset",
						"expression":        `true`,
						"categories":        []string{"managed"},
						"action_parameters": map[string]any{"id": "efb7b8c949ac4650a09736fc376e9aee"},
					}},
				},
			})
		case "/zones/zone-example-001/rulesets/rs-waf-custom-002":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-waf-custom-002", "name": "Custom Admin Guard", "kind": "zone", "phase": "http_request_firewall_custom", "version": "3",
					"rules": []map[string]any{{
						"id": "waf-rule-custom-001", "ref": "block-admin-probes", "action": "block", "enabled": true,
						"description": "Block unauthorized admin probes",
						"expression":  `(http.host eq "admin.example.com")`,
						"categories":  []string{"custom"},
					}},
				},
			})
		case "/zones/zone-example-001/rulesets/rs-origin-001":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-origin-001", "name": "Origin API Route", "kind": "zone", "phase": "http_request_origin", "version": "1",
					"rules": []map[string]any{{
						"id": "edge-origin-001", "action": "route", "enabled": true,
						"description": "Route API hostname to origin port 8443",
						"expression":  `(http.host eq "app.example.com")`,
						"action_parameters": map[string]any{
							"origin": map[string]any{"host": "example-alb-123456.us-east-1.elb.amazonaws.com", "port": 8443},
						},
					}},
				},
			})
		case "/zones/zone-example-001/rulesets/rs-transform-001":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rs-transform-001", "name": "Transform Edge Headers", "kind": "zone", "phase": "http_request_late_transform", "version": "1",
					"rules": []map[string]any{{
						"id": "edge-transform-001", "action": "rewrite", "enabled": true,
						"description": "Stamp edge routing header names",
						"expression":  `(http.host eq "app.example.com")`,
						"action_parameters": map[string]any{
							"headers": map[string]any{
								"X-Edge-Region":   map[string]any{"operation": "set", "value": "us-east"},
								"X-Origin-Verify": map[string]any{"operation": "set", "value": "synthetic-value"},
							},
						},
					}},
				},
			})
		case "/zones/zone-example-001/pagerules":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "edge-page-001", "status": "active", "priority": 1,
					"targets": []map[string]any{{
						"target":     "url",
						"constraint": map[string]any{"operator": "matches", "value": "https://legacy.example.com/*"},
					}},
					"actions": []map[string]any{{"id": "forwarding_url"}},
				}},
			})
		case "/zones/zone-example-001/logpush/jobs":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "8001", "name": "prod-http-s3", "dataset": "http_requests", "enabled": true,
					"destination_conf": "s3://example-edge-logs/cloudflare/http_requests?region=us-east-1",
					"frequency":        "high", "kind": "edge", "last_complete": "2026-12-07T11:55:00Z",
				}},
			})
		case "/accounts/acct-example-001/cfd_tunnel":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-example-001", "name": "prod-edge-tunnel", "status": "healthy",
					"tun_type": "cfd_tunnel", "remote_config": true, "created_at": "2026-01-15T12:00:00Z",
					"connections": []map[string]any{{"client_version": "2026.2.0"}, {"client_version": "2026.2.0"}},
				}},
			})
		case "/accounts/acct-example-001/cfd_tunnel/tun-example-001/configurations":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": map[string]any{
					"config": map[string]any{
						"ingress": []map[string]any{{
							"hostname": "internal.example.com",
							"service":  "http://internal-svc.local:8080",
						}},
					},
				},
			})
		case "/accounts/acct-example-001/access/apps":
			if denyAccessApps {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "app-example-001", "name": "Admin Portal", "type": "self_hosted",
					"domain": "admin.example.com", "self_hosted_domains": []string{"admin.example.com"},
					"session_duration": "12h", "allowed_idps": []string{"idp-1"},
					"auto_redirect_to_identity": false,
					"policies":                  []map[string]any{{"decision": "non_identity"}, {"decision": "allow"}},
				}},
			})
		case "/accounts/acct-example-001/logpush/jobs":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []any{},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func collectConformanceFixture(t *testing.T, generationID string, denyAccessApps bool) sdk.Result {
	t.Helper()

	srv := newConformanceAPIServer(t, denyAccessApps)
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:         srv.URL,
		Token:           "tok",
		ZoneConcurrency: 1,
		Now:             func() time.Time { return conformanceObservedAt },
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	src, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            client,
		RedactionKey:        testRedactionKey(t),
		Now:                 func() time.Time { return conformanceObservedAt },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	res, _, err := src.Collect(context.Background(), testClaim(generationID), grant.Grant{})
	if err != nil {
		t.Fatalf("Collect(%s) error = %v", generationID, err)
	}
	res.ProtocolVersion = collector.ProtocolVersionV1Alpha3
	return res
}

func collectConformanceFixtures(t *testing.T) []sdk.Result {
	t.Helper()
	return []sdk.Result{
		collectConformanceFixture(t, "gen-complete", false),
		collectConformanceFixture(t, "gen-partial", true),
	}
}

func TestEmittedFactsPassConformanceAndSchemas(t *testing.T) {
	t.Parallel()

	fixtures := collectConformanceFixtures(t)
	repeat := collectConformanceFixture(t, "gen-complete", false)
	rawFirst, err := json.Marshal(fixtures[0])
	if err != nil {
		t.Fatalf("json.Marshal(fixtures[0]) error = %v", err)
	}
	rawRepeat, err := json.Marshal(repeat)
	if err != nil {
		t.Fatalf("json.Marshal(repeat) error = %v", err)
	}
	if !bytes.Equal(rawFirst, rawRepeat) {
		t.Fatal("HTTP conformance fixture output is not deterministic across runs")
	}

	manifest, coreFacts, reserved, schemas := conformanceInputs(t)
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          fixtures,
		Mode:              conformance.ModeFixture,
		ReservedFactKinds: reserved,
		CoreFacts:         coreFacts,
		PayloadSchemas:    schemas,
	})
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	seenKinds := make(map[string]bool, len(grant.CoveredKinds()))
	for _, res := range fixtures {
		if err := conformance.ValidatePayloadSchemas(schemas, res); err != nil {
			t.Fatalf("ValidatePayloadSchemas() error = %v", err)
		}
		for _, f := range res.Facts {
			seenKinds[f.Kind] = true
			verifyCanonicalFactDecode(t, f)
		}
	}
	for _, kind := range grant.CoveredKinds() {
		if !seenKinds[kind] {
			t.Errorf("conformance fixtures did not exercise fact kind %q", kind)
		}
	}

	// Negative proof: deleting a required field fails schema validation closed.
	broken := fixtures[0]
	broken.Facts = append([]sdk.Fact(nil), fixtures[0].Facts...)
	brokenPayload := make(map[string]any, len(broken.Facts[0].Payload))
	for k, v := range broken.Facts[0].Payload {
		brokenPayload[k] = v
	}
	delete(brokenPayload, "provider")
	delete(brokenPayload, "account_id")
	broken.Facts[0].Payload = brokenPayload
	if err := conformance.ValidatePayloadSchemas(schemas, broken); err == nil {
		t.Fatal("ValidatePayloadSchemas(missing required field) = nil, want failure")
	}

	if _, err := os.Stat("../testdata/complete.json"); err != nil {
		t.Fatal(err)
	}
}

func verifyCanonicalFactDecode(t *testing.T, f sdk.Fact) {
	t.Helper()
	env := factschema.Envelope{
		FactKind:      f.Kind,
		SchemaVersion: f.SchemaVersion,
		Payload:       f.Payload,
	}
	switch f.Kind {
	case factschema.FactKindCloudResource:
		got, err := factschema.DecodeCloudResource(env)
		if err != nil {
			t.Fatalf("DecodeCloudResource(%s) error = %v", f.StableKey, err)
		}
		if got.Provider != SourceSystem {
			t.Fatalf("DecodeCloudResource(%s) provider = %q, want %q", f.StableKey, got.Provider, SourceSystem)
		}
	case factschema.FactKindCloudDNSRecord:
		got, err := factschema.DecodeCloudDNSRecord(env)
		if err != nil {
			t.Fatalf("DecodeCloudDNSRecord(%s) error = %v", f.StableKey, err)
		}
		if got.Provider != SourceSystem {
			t.Fatalf("DecodeCloudDNSRecord(%s) provider = %q, want %q", f.StableKey, got.Provider, SourceSystem)
		}
	case factschema.FactKindCloudWarning:
		got, err := factschema.DecodeCloudWarning(env)
		if err != nil {
			t.Fatalf("DecodeCloudWarning(%s) error = %v", f.StableKey, err)
		}
		if got.Provider != SourceSystem {
			t.Fatalf("DecodeCloudWarning(%s) provider = %q, want %q", f.StableKey, got.Provider, SourceSystem)
		}
	}
}
