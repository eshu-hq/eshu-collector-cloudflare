// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

// ResourceUse reports bounded cost for operator dashboards and claim execution.
type ResourceUse struct {
	// MaxRecordsPerClaim bounds one claim's fact emission.
	MaxRecordsPerClaim int `json:"max_records_per_claim"`
	// MaxPayloadBytes bounds one emitted payload.
	MaxPayloadBytes int `json:"max_payload_bytes"`
	// ClaimTimeoutSeconds bounds one claim's wall time.
	ClaimTimeoutSeconds int `json:"claim_timeout_seconds"`
	// MaxPageBytes bounds each emitted stdout page document on v1alpha3.
	MaxPageBytes int `json:"max_page_bytes"`
}

// DefaultResourceUse returns the default bounded cost configuration sized so
// worst-case emission (5,000 facts x 32 KiB payload) fits well inside the
// extension host's 64-page reassembly cap (DefaultMaxResultPages).
func DefaultResourceUse() ResourceUse {
	return ResourceUse{
		MaxRecordsPerClaim:  5000,
		MaxPayloadBytes:     32768,
		ClaimTimeoutSeconds: 300,
		MaxPageBytes:        int(DefaultMaxPageBytes),
	}
}
