// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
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
	return filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", pageCacheDirName, os.Getuid()))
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

func claimsEqual(a, b sdk.Claim) bool {
	return a.ComponentID == b.ComponentID &&
		a.InstanceID == b.InstanceID &&
		a.CollectorKind == b.CollectorKind &&
		a.SourceSystem == b.SourceSystem &&
		a.Scope == b.Scope &&
		a.SourceRunID == b.SourceRunID &&
		a.GenerationID == b.GenerationID &&
		a.WorkItemID == b.WorkItemID &&
		a.FencingToken == b.FencingToken &&
		a.Attempt == b.Attempt &&
		a.Deadline.Equal(b.Deadline) &&
		a.ConfigHandle == b.ConfigHandle &&
		slices.Equal(a.ScopeQueries, b.ScopeQueries) &&
		slices.Equal(a.ScopeCVEIDs, b.ScopeCVEIDs)
}

func isResumableCacheState(state sdk.ResultState) bool {
	return state == sdk.ResultComplete || state == sdk.ResultPartial
}

func randomTempName() (string, bool) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	return ".page-" + hex.EncodeToString(raw[:]) + ".tmp", true
}

func openVerifiedCacheRoot(dir string, create bool) (*os.Root, string) {
	if strings.TrimSpace(dir) == "" {
		return nil, "empty_dir"
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "mkdir_failed"
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "not_found"
		}
		return nil, "lstat_failed"
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, "invalid_dir_type"
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, "insecure_dir_mode"
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "open_root_failed"
	}
	return root, ""
}

func logPageCacheWarn(ctx context.Context, logger *slog.Logger, op, reason string) {
	if logger == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	logger.WarnContext(
		ctx,
		"cloudflare page cache operation failed",
		slog.String("operation", op),
		slog.String("reason", reason),
	)
}

func savePagedGeneration(ctx context.Context, dir, key string, fullResult sdk.Result, outcomeDigest string, now time.Time, logger *slog.Logger) {
	if !isValidCacheKey(key) {
		return
	}
	root, reason := openVerifiedCacheRoot(dir, true)
	if root == nil {
		logPageCacheWarn(ctx, logger, "save", reason)
		return
	}
	defer func() {
		_ = root.Close()
	}()
	sweepExpiredPageCache(root, now)
	payload, err := json.Marshal(cachedPagedGeneration{
		Result:        fullResult,
		OutcomeDigest: outcomeDigest,
	})
	if err != nil {
		logPageCacheWarn(ctx, logger, "save", "marshal_failed")
		return
	}
	if len(payload) > maxPageCacheBytes {
		logPageCacheWarn(ctx, logger, "save", "payload_too_large")
		return
	}
	tmpRel, ok := randomTempName()
	if !ok {
		logPageCacheWarn(ctx, logger, "save", "temp_name_failed")
		return
	}
	tmp, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		logPageCacheWarn(ctx, logger, "save", "open_temp_failed")
		return
	}
	cleanup := func() {
		_ = root.Remove(tmpRel)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		cleanup()
		logPageCacheWarn(ctx, logger, "save", "write_failed")
		return
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		logPageCacheWarn(ctx, logger, "save", "close_failed")
		return
	}
	if err := root.Rename(tmpRel, key+".json"); err != nil {
		cleanup()
		logPageCacheWarn(ctx, logger, "save", "rename_failed")
	}
}

func loadPagedGeneration(ctx context.Context, dir, key string, logger *slog.Logger) (sdk.Result, string, bool) {
	if !isValidCacheKey(key) {
		return sdk.Result{}, "", false
	}
	root, reason := openVerifiedCacheRoot(dir, false)
	if root == nil {
		if reason != "not_found" {
			logPageCacheWarn(ctx, logger, "load", reason)
		}
		return sdk.Result{}, "", false
	}
	defer func() {
		_ = root.Close()
	}()
	f, err := root.Open(key + ".json")
	if err != nil {
		if !os.IsNotExist(err) {
			logPageCacheWarn(ctx, logger, "load", "open_failed")
		}
		return sdk.Result{}, "", false
	}
	defer func() {
		_ = f.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(f, maxPageCacheBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxPageCacheBytes {
		logPageCacheWarn(ctx, logger, "load", "read_failed")
		return sdk.Result{}, "", false
	}
	var cached cachedPagedGeneration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cached); err != nil {
		logPageCacheWarn(ctx, logger, "load", "decode_failed")
		return sdk.Result{}, "", false
	}
	if len(cached.Result.Facts) == 0 || !isResumableCacheState(cached.Result.State) {
		logPageCacheWarn(ctx, logger, "load", "invalid_cached_state")
		return sdk.Result{}, "", false
	}
	return cached.Result, cached.OutcomeDigest, true
}

func deletePagedGeneration(dir, key string) {
	if !isValidCacheKey(key) {
		return
	}
	root, _ := openVerifiedCacheRoot(dir, false)
	if root == nil {
		return
	}
	defer func() {
		_ = root.Close()
	}()
	_ = root.Remove(key + ".json")
}

func sweepExpiredPageCache(root *os.Root, now time.Time) {
	dirFile, err := root.Open(".")
	if err != nil {
		return
	}
	defer func() {
		_ = dirFile.Close()
	}()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return
	}
	cutoff := now.Add(-pageCacheTTL)
	for _, entry := range entries {
		name := entry.Name()
		isCacheFile := strings.HasSuffix(name, ".json")
		isOrphanTmp := strings.HasPrefix(name, ".page-") && strings.HasSuffix(name, ".tmp")
		if entry.IsDir() || (!isCacheFile && !isOrphanTmp) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = root.Remove(name)
		}
	}
}
