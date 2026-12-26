// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector runs the standalone Cloudflare edge collector satellite.
//
// It serves two modes: offline fixture smoke runs (--input) and SDK host
// stdio collection (--sdk-stdio over collector-sdk/v1alpha3 and
// collector-sdk/v1alpha1). Paged v1alpha3 output reuses the root package
// pagination envelope (PaginateResult, CursorCacheKey) with a verified
// on-disk page cache so continuation resumes never re-collect.
package main
