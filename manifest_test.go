// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	"gopkg.in/yaml.v3"
)

// digestPattern requires a lowercase hex sha256 OCI digest, the canonical
// form the registry and scripts/pin-digest.sh emit.
var digestPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// wantCompatibleCore is the core version range this collector release declares
// in spec.compatibleCore.
const wantCompatibleCore = ">=0.1.1 <0.2.0"

// wantReducerPhases are the core reducer phases that consume this
// collector's facts, declared in spec.consumerContracts.reducer.phases.
var wantReducerPhases = []string{
	"cloudflare_resource_materialization",
	"dns_record_materialization",
	"multi_cloud_runtime_drift",
}

type manifestFact struct {
	Kind             string   `yaml:"kind"`
	PayloadSchemaRef string   `yaml:"payloadSchemaRef"`
	SchemaVersions   []string `yaml:"schemaVersions"`
	SourceConfidence []string `yaml:"sourceConfidence"`
}

type manifestFile struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		ID        string `yaml:"id"`
		Name      string `yaml:"name"`
		Publisher string `yaml:"publisher"`
		Version   string `yaml:"version"`
	} `yaml:"metadata"`
	Spec struct {
		CompatibleCore string   `yaml:"compatibleCore"`
		ComponentType  string   `yaml:"componentType"`
		CollectorKinds []string `yaml:"collectorKinds"`
		Runtime        struct {
			SDKProtocol string `yaml:"sdkProtocol"`
			Adapter     string `yaml:"adapter"`
		} `yaml:"runtime"`
		Artifacts []struct {
			Platform string `yaml:"platform"`
			Image    string `yaml:"image"`
		} `yaml:"artifacts"`
		EmittedFacts      []manifestFact `yaml:"emittedFacts"`
		ConsumerContracts struct {
			Reducer struct {
				Phases []string `yaml:"phases"`
			} `yaml:"reducer"`
		} `yaml:"consumerContracts"`
		Telemetry struct {
			MetricsPrefix string `yaml:"metricsPrefix"`
		} `yaml:"telemetry"`
	} `yaml:"spec"`
}

func loadManifest(t *testing.T) manifestFile {
	t.Helper()
	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest manifestFile
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	return manifest
}

var cloudflareEmittedFacts = []manifestFact{
	{Kind: "cloudflare_zone", PayloadSchemaRef: "cloudflare_zone", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_dns_record", PayloadSchemaRef: "cloudflare_dns_record", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_waf_ruleset", PayloadSchemaRef: "cloudflare_waf_ruleset", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_edge_rule", PayloadSchemaRef: "cloudflare_edge_rule", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_zero_trust_tunnel", PayloadSchemaRef: "cloudflare_zero_trust_tunnel", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_access_app", PayloadSchemaRef: "cloudflare_access_app", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_logpush_job", PayloadSchemaRef: "cloudflare_logpush_job", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloudflare_collection_warning", PayloadSchemaRef: "cloudflare_collection_warning", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloud.resource", PayloadSchemaRef: "cloud.resource", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloud.dns_record", PayloadSchemaRef: "cloud.dns_record", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
	{Kind: "cloud.warning", PayloadSchemaRef: "cloud.warning", SchemaVersions: []string{"1.0.0"}, SourceConfidence: []string{"reported"}},
}

// TestManifestReleaseProvenance proves the component manifest declares the
// Cloudflare collector identity, v1alpha3 process runtime, digest-pinned
// artifact reference, metrics prefix, all 8 cloudflare_* fact kinds, and
// the 3 additive canonical cloud.* fact kinds.
func TestManifestReleaseProvenance(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if manifest.APIVersion != "eshu.dev/v1alpha1" || manifest.Kind != "ComponentPackage" {
		t.Fatalf("apiVersion/kind = %q/%q, want eshu.dev/v1alpha1/ComponentPackage", manifest.APIVersion, manifest.Kind)
	}
	if manifest.Metadata.ID != ComponentID {
		t.Fatalf("manifest id = %q, want %q", manifest.Metadata.ID, ComponentID)
	}
	if strings.TrimSpace(manifest.Metadata.Name) == "" || manifest.Metadata.Publisher != "eshu-hq" {
		t.Fatalf("manifest name/publisher = %q/%q, want non-empty/eshu-hq", manifest.Metadata.Name, manifest.Metadata.Publisher)
	}
	if strings.TrimSpace(manifest.Metadata.Version) == "" {
		t.Fatal("manifest missing metadata.version")
	}
	if manifest.Spec.ComponentType != "collector" {
		t.Fatalf("manifest componentType = %q, want collector", manifest.Spec.ComponentType)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || manifest.Spec.CollectorKinds[0] != CollectorKind {
		t.Fatalf("manifest collectorKinds = %v, want [%s]", manifest.Spec.CollectorKinds, CollectorKind)
	}
	if manifest.Spec.Runtime.SDKProtocol != ProtocolVersionV1Alpha3 {
		t.Fatalf("manifest sdkProtocol = %q, want %s", manifest.Spec.Runtime.SDKProtocol, ProtocolVersionV1Alpha3)
	}
	if manifest.Spec.Runtime.Adapter != "process" {
		t.Fatalf("manifest adapter = %q, want process", manifest.Spec.Runtime.Adapter)
	}
	if len(manifest.Spec.Artifacts) == 0 {
		t.Fatal("manifest declares no artifacts")
	}
	for _, artifact := range manifest.Spec.Artifacts {
		if artifact.Platform != "linux/amd64" {
			t.Fatalf("artifact platform = %q, want linux/amd64", artifact.Platform)
		}
		if !digestPattern.MatchString(artifact.Image) {
			t.Fatalf("artifact image %q is not digest-pinned", artifact.Image)
		}
		if strings.Contains(artifact.Image, ":latest") {
			t.Fatalf("artifact image %q uses a mutable tag", artifact.Image)
		}
	}
	declared := make(map[string]manifestFact, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		if strings.TrimSpace(family.Kind) == "" {
			t.Fatal("emitted fact kind empty")
		}
		if _, dup := declared[family.Kind]; dup {
			t.Fatalf("manifest declares %q twice", family.Kind)
		}
		declared[family.Kind] = family
	}
	for _, want := range cloudflareEmittedFacts {
		got, ok := declared[want.Kind]
		if !ok {
			t.Errorf("manifest does not declare %q", want.Kind)
			continue
		}
		if got.PayloadSchemaRef != want.PayloadSchemaRef {
			t.Errorf("manifest %q payloadSchemaRef = %q, want %q", want.Kind, got.PayloadSchemaRef, want.PayloadSchemaRef)
		}
		if len(got.SchemaVersions) != 1 || got.SchemaVersions[0] != want.SchemaVersions[0] {
			t.Errorf("manifest %q versions = %v, want %v", want.Kind, got.SchemaVersions, want.SchemaVersions)
		}
		if len(got.SourceConfidence) != 1 || got.SourceConfidence[0] != "reported" {
			t.Errorf("manifest %q confidence = %v, want [reported]", want.Kind, got.SourceConfidence)
		}
	}
	if len(declared) != len(cloudflareEmittedFacts) {
		t.Errorf("manifest declares %d kinds, want %d", len(declared), len(cloudflareEmittedFacts))
	}
	if manifest.Spec.Telemetry.MetricsPrefix != MetricsPrefix {
		t.Fatalf("manifest metrics prefix = %q, want %q", manifest.Spec.Telemetry.MetricsPrefix, MetricsPrefix)
	}
	if len(ManifestYAML) == 0 {
		t.Fatal("embedded ManifestYAML is empty")
	}
}

// TestManifestArtifactDigestFormat verifies every artifact image is pinned by
// a real non-zero lowercase sha256 digest (`@sha256:<64 lowercase hex>`) rather
// than a mutable tag or the pre-release all-zero placeholder.
func TestManifestArtifactDigestFormat(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	for _, artifact := range manifest.Spec.Artifacts {
		if !digestPattern.MatchString(artifact.Image) {
			t.Fatalf("artifact image %q does not match @sha256:<64 lowercase hex>", artifact.Image)
		}
		if strings.HasSuffix(artifact.Image, "@sha256:"+strings.Repeat("0", 64)) {
			t.Fatalf("artifact image %q still carries the all-zero placeholder digest", artifact.Image)
		}
	}
	for name, bad := range map[string]string{
		"uppercase hex": "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:" + strings.Repeat("A", 64),
		"63 hex chars":  "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:" + strings.Repeat("a", 63),
		"65 hex chars":  "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:" + strings.Repeat("a", 65),
		"tag only":      "ghcr.io/eshu-hq/eshu-collector-cloudflare:v0.1.1",
	} {
		if digestPattern.MatchString(bad) {
			t.Errorf("%s: digestPattern accepted malformed ref %q", name, bad)
		}
	}
}

// TestManifestDeclaresCompatibleCore verifies spec.compatibleCore pins the
// supported core version range.
func TestManifestDeclaresCompatibleCore(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if manifest.Spec.CompatibleCore != wantCompatibleCore {
		t.Fatalf("spec.compatibleCore = %q, want %q", manifest.Spec.CompatibleCore, wantCompatibleCore)
	}
}

// TestManifestDeclaresReducerConsumerContracts verifies the manifest names the
// core reducer phases that consume the emitted Cloudflare facts.
func TestManifestDeclaresReducerConsumerContracts(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	got := manifest.Spec.ConsumerContracts.Reducer.Phases
	if !slices.Equal(got, wantReducerPhases) {
		t.Fatalf("spec.consumerContracts.reducer.phases = %v, want %v", got, wantReducerPhases)
	}
}

// TestManifestLockstepWithGrantConstants verifies grant.ProducerID, grant.Version,
// and grant.Scope stay in lockstep with manifest.yaml across releases.
func TestManifestLockstepWithGrantConstants(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if grant.ProducerID != manifest.Metadata.ID {
		t.Fatalf("grant.ProducerID = %q, manifest metadata.id = %q", grant.ProducerID, manifest.Metadata.ID)
	}
	if grant.Version != manifest.Metadata.Version {
		t.Fatalf("grant.Version = %q, manifest metadata.version = %q", grant.Version, manifest.Metadata.Version)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || grant.Scope != manifest.Spec.CollectorKinds[0] {
		t.Fatalf("grant.Scope = %q, manifest collectorKinds = %v", grant.Scope, manifest.Spec.CollectorKinds)
	}
}
