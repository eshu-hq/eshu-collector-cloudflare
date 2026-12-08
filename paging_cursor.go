// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

type pageCursor struct {
	Version         int    `json:"v"`
	NextPage        int    `json:"next"`
	TotalFacts      int    `json:"total"`
	GenerationID    string `json:"gen"`
	ObservedAtNanos int64  `json:"obs"`
	FreshnessHint   string `json:"fresh,omitempty"`
	TrustedDeletion bool   `json:"td,omitempty"`
	Digest          string `json:"digest"`
	PageSizes       []int  `json:"sizes"`
}

func encodePageCursor(cursor pageCursor) (string, error) {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", fmt.Errorf("encode page cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodePageCursor(encoded string) (pageCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(raw) == 0 {
		return pageCursor{}, fmt.Errorf("decode page cursor: invalid encoding")
	}
	var cursor pageCursor
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cursor); err != nil {
		return pageCursor{}, fmt.Errorf("decode page cursor: %w", err)
	}
	if cursor.Version != pageCursorVersion {
		return pageCursor{}, fmt.Errorf("decode page cursor: version %d is unsupported", cursor.Version)
	}
	if cursor.NextPage < 1 || cursor.TotalFacts < 1 {
		return pageCursor{}, fmt.Errorf("decode page cursor: invalid resume position")
	}
	if strings.TrimSpace(cursor.GenerationID) == "" {
		return pageCursor{}, fmt.Errorf("decode page cursor: generation is required")
	}
	if strings.TrimSpace(cursor.Digest) == "" {
		return pageCursor{}, fmt.Errorf("decode page cursor: digest is required")
	}
	return cursor, nil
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
