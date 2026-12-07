// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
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
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	"gopkg.in/yaml.v3"
)

func conformanceInputs(t *testing.T) (conformance.Manifest, *conformance.CoreFactContext, []string, map[string]json.RawMessage) {
	t.Helper()

	var manifest conformance.Manifest
	if err := yaml.Unmarshal(collector.ManifestYAML, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(ManifestYAML) error = %v", err)
	}
	manifest.Spec.ConsumerContracts.Reducer.Phases = []string{conformance.SourceEvidenceOnlyReducerPhase}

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
			ReducerPhases:    []string{conformance.SourceEvidenceOnlyReducerPhase},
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

func TestEmittedFactsPassConformanceAndSchemas(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	key := testRedactionKey(t)

	// 1) Collect complete fixture (7 non-warning cloudflare_* fact kinds).
	completeSrc, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            loadTestFixtureProvider(t),
		RedactionKey:        key,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	completeRes, _, err := completeSrc.Collect(context.Background(), testClaim("gen-complete"), grant.Grant{})
	if err != nil {
		t.Fatalf("Collect(complete) error = %v", err)
	}
	completeRes.ProtocolVersion = collector.ProtocolVersionV1Alpha3

	// 2) Collect partial live mock covering cloudflare_collection_warning (HTTP 403).
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			writeJSONResponse(t, w, map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-example-001"}}},
			})
		case "/zones/z-1/settings/ssl", "/zones/z-1/settings/min_tls_version", "/zones/z-1/settings/always_use_https":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": map[string]any{"id": "setting", "value": "strict"}})
		case "/zones/z-1/dns_records", "/zones/z-1/rulesets", "/zones/z-1/pagerules", "/zones/z-1/logpush/jobs",
			"/accounts/acct-example-001/cfd_tunnel", "/accounts/acct-example-001/logpush/jobs":
			writeJSONResponse(t, w, map[string]any{"success": true, "result": []any{}})
		case "/accounts/acct-example-001/access/apps":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer partialSrv.Close()
	liveClient, _ := NewClient(ClientConfig{BaseURL: partialSrv.URL, Token: "tok"})
	partialSrc, _ := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "cf-primary",
		AccountID:           "acct-example-001",
		Provider:            liveClient,
		RedactionKey:        key,
		Now:                 func() time.Time { return now },
	})
	partialRes, _, err := partialSrc.Collect(context.Background(), testClaim("gen-partial"), grant.Grant{})
	if err != nil {
		t.Fatalf("Collect(partial) error = %v", err)
	}
	partialRes.ProtocolVersion = collector.ProtocolVersionV1Alpha3

	manifest, coreFacts, reserved, schemas := conformanceInputs(t)
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{completeRes, partialRes},
		Mode:              conformance.ModeFixture,
		ReservedFactKinds: reserved,
		CoreFacts:         coreFacts,
		PayloadSchemas:    schemas,
	})
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	seenKinds := make(map[string]bool, 8)
	for _, res := range []sdk.Result{completeRes, partialRes} {
		if err := conformance.ValidatePayloadSchemas(schemas, res); err != nil {
			t.Fatalf("ValidatePayloadSchemas() error = %v", err)
		}
		for _, f := range res.Facts {
			seenKinds[f.Kind] = true
		}
	}
	for _, kind := range grant.CoveredKinds() {
		if !seenKinds[kind] {
			t.Errorf("conformance fixtures did not exercise fact kind %q", kind)
		}
	}

	// Negative proof: deleting a required field fails schema validation closed.
	broken := completeRes
	broken.Facts = append([]sdk.Fact(nil), completeRes.Facts...)
	brokenPayload := make(map[string]any, len(broken.Facts[0].Payload))
	for k, v := range broken.Facts[0].Payload {
		brokenPayload[k] = v
	}
	delete(brokenPayload, "account_id")
	broken.Facts[0].Payload = brokenPayload
	if err := conformance.ValidatePayloadSchemas(schemas, broken); err == nil {
		t.Fatal("ValidatePayloadSchemas(missing account_id) = nil, want failure")
	}

	if _, err := os.Stat("../testdata/complete.json"); err != nil {
		t.Fatal(err)
	}
}
