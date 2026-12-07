// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector provides the root manifest identity, operator health monitor,
// and collector-sdk/v1alpha3 result pagination for the Cloudflare collector.
package collector

import (
	_ "embed"
)

const (
	// ComponentID is this collector's manifest identity. It stays in sync with
	// manifest.yaml metadata.id.
	ComponentID = "collector-cloudflare"
	// CollectorKind is the Cloudflare collector family.
	CollectorKind = "cloudflare"
	// SourceSystem names the observed source: the Cloudflare REST API v4.
	SourceSystem = "cloudflare"
	// MetricsPrefix is the component-owned metric prefix from the manifest.
	MetricsPrefix = "eshu_dp_cloudflare_"
)

// ManifestYAML is the embedded collector manifest (manifest.yaml) that the
// seed installer stamps with the deployed image reference at install time.
//
//go:embed manifest.yaml
var ManifestYAML []byte
