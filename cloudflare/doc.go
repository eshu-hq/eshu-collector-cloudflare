// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package cloudflare implements the read-only Cloudflare REST API v4 client,
// fixture loader, keyed redaction boundary, deterministic generation accumulator,
// OpenTelemetry metric and span instrumentation, and claim-driven source for
// dev.eshu.collector.cloudflare.
//
// All payloads are encoded through github.com/eshu-hq/eshu-sdk/factschema
// (EncodeCloudflare* for the 8 legacy cloudflare_* kinds and EncodeCloud* for
// the 3 additive canonical cloud.* kinds). Raw API tokens, raw WAF/edge rule
// expressions, raw modified HTTP header values, sensitive DNS TXT values, and
// Logpush credentials or log payloads are never persisted in emitted facts,
// spans, or operator logs.
package cloudflare
