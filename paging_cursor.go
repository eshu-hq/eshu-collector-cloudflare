// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	sdkpaging "github.com/eshu-hq/eshu-sdk/collector/paging"
)

// pageCursor is the versioned continuation token minted between v1alpha3
// result pages. It aliases the collector/paging cursor so this package keeps
// only the Cloudflare cache key derivation.
type pageCursor = sdkpaging.Cursor

func encodePageCursor(cursor pageCursor) (string, error) {
	return sdkpaging.EncodeCursor(cursor)
}

func decodePageCursor(encoded string) (pageCursor, error) {
	return sdkpaging.DecodeCursor(encoded)
}

// CursorCacheKey derives a deterministic 64-char hex cache key binding a
// v1alpha3 continuation cursor to scopeID, GenerationID, and Digest.
func CursorCacheKey(scopeID, encodedCursor string) (string, bool) {
	scope := strings.TrimSpace(scopeID)
	if scope == "" || strings.TrimSpace(encodedCursor) == "" {
		return "", false
	}
	cursor, err := decodePageCursor(encodedCursor)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256([]byte(scope + "\x00" + cursor.GenerationID + "\x00" + cursor.Digest))
	return hex.EncodeToString(sum[:]), true
}
