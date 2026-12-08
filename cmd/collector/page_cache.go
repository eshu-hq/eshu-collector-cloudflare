// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const (
	pageCacheDirName  = "eshu-cloudflare-page-cache"
	pageCacheTTL      = 15 * time.Minute
	maxPageCacheBytes = 128 << 20
)

type cachedPagedGeneration struct {
	Result        sdk.Result `json:"result"`
	OutcomeDigest string     `json:"outcome_digest"`
}

func defaultPageCacheDir() string {
	return filepath.Join(os.TempDir(), pageCacheDirName)
}

func isValidCacheKey(key string) bool {
	if len(key) != 64 {
		return false
	}
	for i := range len(key) {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func randomTempName() (string, bool) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	return ".page-" + hex.EncodeToString(raw[:]) + ".tmp", true
}

func savePagedGeneration(dir, key string, fullResult sdk.Result, outcomeDigest string, now time.Time) {
	if strings.TrimSpace(dir) == "" || !isValidCacheKey(key) {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() {
		_ = root.Close()
	}()
	sweepExpiredPageCache(dir, root, now)
	payload, err := json.Marshal(cachedPagedGeneration{
		Result:        fullResult,
		OutcomeDigest: outcomeDigest,
	})
	if err != nil || len(payload) > maxPageCacheBytes {
		return
	}
	tmpRel, ok := randomTempName()
	if !ok {
		return
	}
	tmp, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	cleanup := func() {
		_ = root.Remove(tmpRel)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		cleanup()
		return
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return
	}
	if err := root.Rename(tmpRel, key+".json"); err != nil {
		cleanup()
	}
}

func loadPagedGeneration(dir, key string) (sdk.Result, string, bool) {
	if strings.TrimSpace(dir) == "" || !isValidCacheKey(key) {
		return sdk.Result{}, "", false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return sdk.Result{}, "", false
	}
	defer func() {
		_ = root.Close()
	}()
	f, err := root.Open(key + ".json")
	if err != nil {
		return sdk.Result{}, "", false
	}
	defer func() {
		_ = f.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(f, maxPageCacheBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxPageCacheBytes {
		return sdk.Result{}, "", false
	}
	var cached cachedPagedGeneration
	if err := json.Unmarshal(raw, &cached); err != nil {
		return sdk.Result{}, "", false
	}
	if len(cached.Result.Facts) == 0 {
		return sdk.Result{}, "", false
	}
	return cached.Result, cached.OutcomeDigest, true
}

func deletePagedGeneration(dir, key string) {
	if strings.TrimSpace(dir) == "" || !isValidCacheKey(key) {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() {
		_ = root.Close()
	}()
	_ = root.Remove(key + ".json")
}

func sweepExpiredPageCache(dir string, root *os.Root, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-pageCacheTTL)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = root.Remove(entry.Name())
		}
	}
}
