// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector provides the root manifest identity, bounded resource
// defaults, and collector-sdk/v1alpha3 result pagination for the standalone
// Cloudflare collector satellite (github.com/eshu-hq/eshu-collector-cloudflare).
//
// Root responsibilities:
//   - Embedded component manifest (ManifestYAML) and identity constants
//     (ComponentID, CollectorKind, SourceSystem, MetricsPrefix).
//   - Bounded claim resource configuration (ResourceUse, DefaultResourceUse),
//     tracked at runtime with github.com/eshu-hq/eshu-sdk/collector/health.
//   - Deterministic v1alpha3 result pagination, stdout byte bounds, and page
//     continuation cursors (PaginateResult, PagedResult, SplitFacts, PageDigest,
//     ClampMaxPageBytes, CursorCacheKey).
//
// Supporting packages in this module:
//   - cmd/collector: CLI entrypoint for offline fixture smoke runs (--input),
//     SDK host stdio collection (--sdk-stdio over collector-sdk/v1alpha3 and
//     collector-sdk/v1alpha1), and container seed installation (seed).
//   - cloudflare: read-only Cloudflare REST API v4 client, fixture loader,
//     deterministic generation accumulator, OpenTelemetry metrics, and
//     claim-driven source.
//   - redact: keyed HMAC-SHA256 fingerprinting and URL, DNS, and Logpush
//     sanitization applied before serialization.
//   - grant: fail-closed validation of core-issued producer grants covering
//     the 8 cloudflare_* fact kinds.
package collector
