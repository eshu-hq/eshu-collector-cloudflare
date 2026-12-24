// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector is the root package of eshu-collector-cloudflare, a
// standalone, read-only Cloudflare edge collector that runs as an
// out-of-process componentType: collector extension for Eshu.
//
// The collector reads Cloudflare account and zone configuration through the
// Cloudflare REST API v4 in live mode, or from an offline fixture JSON file
// for local and test runs. It never writes to Cloudflare. Credentials and
// the redaction key are read only from the process environment
// (CLOUDFLARE_API_TOKEN and ESHU_CLOUDFLARE_REDACTION_KEY); secret-like keys
// embedded in the SDK config object are rejected.
//
// Sensitive expressions, header values, DNS values, and credentials are
// stripped or keyed-HMAC fingerprinted before serialization, so emitted
// facts and operator logs carry no raw secrets. Results are typed
// eshu-sdk/factschema/cloudflare/v1 facts delivered over collector-sdk/v1alpha3
// (paged) with collector-sdk/v1alpha1 single-shot compatibility.
//
// This root package holds the manifest identity, the operator health
// monitor and resource bounds, and v1alpha3 result pagination. The
// cloudflare subpackage implements the API client, fixture loader,
// redaction boundary, and fact generation; cmd/collector is the process
// entry point (--sdk-stdio, --input fixture runs, and seed mode).
package collector
