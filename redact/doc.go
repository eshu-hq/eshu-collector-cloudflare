// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package redact provides keyed HMAC-SHA256 fingerprinting and URL/DNS
// sanitization so Cloudflare collector payloads never persist raw secrets,
// credentials, WAF/edge rule expressions, or credentialed endpoints.
//
// Keyed markers delegate to github.com/eshu-hq/eshu-sdk/collector/redact so
// this package keeps only Cloudflare-specific classification and
// sanitization rules.
package redact
