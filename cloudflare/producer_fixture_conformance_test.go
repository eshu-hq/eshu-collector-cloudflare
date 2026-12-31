// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

const (
	producerFixtureRelPath     = "testdata/contract-fixture.json"
	producerFixtureFilePath    = "../testdata/contract-fixture.json"
	producerFixturePinFilePath = "../testdata/contract-fixture.pin.json"
)

func newProducerFixtureAPIServer(t *testing.T) *httptest.Server {
	t.Helper()

	base := newConformanceAPIServer(t, false)
	t.Cleanup(base.Close)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/accounts/acct-example-001/logpush/jobs" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		base.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProducerFixtureConformance(t *testing.T) {
	t.Parallel()

	srv := newProducerFixtureAPIServer(t)
	manifest, coreFacts, reserved, schemas := conformanceInputs(t)
	contract := manifest.Contract()
	redactionKey := testRedactionKey(t)

	collect := func() (sdk.Result, error) {
		client, err := NewClient(ClientConfig{
			BaseURL:         srv.URL,
			Token:           "tok",
			ZoneConcurrency: 1,
			Now:             func() time.Time { return conformanceObservedAt },
		})
		if err != nil {
			return sdk.Result{}, err
		}
		src, err := NewClaimedSource(SourceConfig{
			CollectorInstanceID: "cf-primary",
			AccountID:           "acct-example-001",
			Provider:            client,
			RedactionKey:        redactionKey,
			Now:                 func() time.Time { return conformanceObservedAt },
		})
		if err != nil {
			return sdk.Result{}, err
		}
		res, _, err := src.Collect(context.Background(), testClaim("gen-contract"), grant.Grant{})
		if err != nil {
			return sdk.Result{}, err
		}
		res.ProtocolVersion = collector.ProtocolVersionV1Alpha3
		for i := range res.Statuses {
			if res.Statuses[i].SourceLatencyMS < 0 {
				return sdk.Result{}, fmt.Errorf("statuses[%d].SourceLatencyMS = %d, want >= 0", i, res.Statuses[i].SourceLatencyMS)
			}
			res.Statuses[i].SourceLatencyMS = 0
		}
		return res, nil
	}

	opts := conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:    schemas,
			Contract:          &contract,
			Manifest:          &manifest,
			CoreFacts:         coreFacts,
			ReservedFactKinds: reserved,
			HostRewrites: map[string]string{
				srv.URL:                          "https://cloudflare.example.test",
				"https://api.cloudflare.com":     "https://cloudflare.example.test",
				"http://internal-svc.local:8080": "http://origin.example.test:8080",
			},
			EnforcePlaceholderHosts: true,
		},
		Collect: collect,
	}

	if os.Getenv("ESHU_UPDATE_PRODUCER_FIXTURE") == "1" {
		artifact, err := conformance.VerifyProducerFixture(opts)
		if err != nil {
			t.Fatalf("VerifyProducerFixture(update) error = %v", err)
		}
		writeProducerFixture(t, artifact)
		return
	}

	committedJSON, err := os.ReadFile(producerFixtureFilePath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1)", producerFixtureFilePath, err)
	}
	pinRaw, err := os.ReadFile(producerFixturePinFilePath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1)", producerFixturePinFilePath, err)
	}
	var pin conformance.ProducerFixturePin
	if err := json.Unmarshal(pinRaw, &pin); err != nil {
		t.Fatalf("decode %s: %v", producerFixturePinFilePath, err)
	}

	opts.CommittedJSON = committedJSON
	opts.CommittedSHA256 = pin.SHA256

	artifact, err := conformance.VerifyProducerFixture(opts)
	if err != nil {
		t.Fatalf("VerifyProducerFixture() error = %v", err)
	}

	if pin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin.SchemaVersion = %q, want %q", pin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if pin.FixturePath != producerFixtureRelPath {
		t.Fatalf("pin.FixturePath = %q, want %q", pin.FixturePath, producerFixtureRelPath)
	}
	if pin.FactCount != artifact.FactCount {
		t.Fatalf("pin.FactCount = %d, want %d", pin.FactCount, artifact.FactCount)
	}
	if !slices.Equal(pin.FactKinds, artifact.FactKinds) {
		t.Fatalf("pin.FactKinds = %v, want %v", pin.FactKinds, artifact.FactKinds)
	}
	if pin.SHA256 != artifact.SHA256 {
		t.Fatalf("pin.SHA256 = %q, want %q", pin.SHA256, artifact.SHA256)
	}
	for _, kind := range grant.CoveredKinds() {
		if !slices.Contains(artifact.FactKinds, kind) {
			t.Errorf("producer fixture missing declared fact kind %q", kind)
		}
	}
}

func writeProducerFixture(t *testing.T, artifact conformance.ProducerFixtureArtifact) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(producerFixtureFilePath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(producerFixtureFilePath), err)
	}
	if err := os.WriteFile(producerFixtureFilePath, artifact.CanonicalJSON, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixtureFilePath, err)
	}
	pinBytes, err := json.MarshalIndent(artifact.Pin(producerFixtureRelPath), "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	pinBytes = append(pinBytes, '\n')
	if err := os.WriteFile(producerFixturePinFilePath, pinBytes, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePinFilePath, err)
	}
}
