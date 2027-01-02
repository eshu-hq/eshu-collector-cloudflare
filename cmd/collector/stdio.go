// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"go.opentelemetry.io/otel/trace"
)

type sdkRequest = sdk.Request

type stdioPlan struct {
	request        sdk.Request
	inputPath      string
	sourceURI      string
	previousDigest string
	limits         collector.ResourceUse
	claim          sdk.Claim
	protocol       string
	continuation   *collector.PageContinuation
	liveMode       bool
	accountID      string
	accountName    string
	zoneIDs        []string
	baseURL        string
}

func parseSDKStdio(stdin io.Reader) (stdioPlan, error) {
	var request sdkRequest
	if err := stdio.DecodeRequest(stdin, &request); err != nil {
		return stdioPlan{}, err
	}
	if err := stdio.RequireProtocol(request.ProtocolVersion, sdk.ProtocolVersionV1Alpha1, collector.ProtocolVersionV1Alpha3); err != nil {
		return stdioPlan{}, err
	}
	protocol := strings.TrimSpace(request.ProtocolVersion)
	if request.Continuation != nil && strings.TrimSpace(request.Continuation.Cursor) != "" && protocol != collector.ProtocolVersionV1Alpha3 {
		return stdioPlan{}, fmt.Errorf("continuation requires protocol_version %q", collector.ProtocolVersionV1Alpha3)
	}
	if request.TraceContext != nil {
		if protocol != collector.ProtocolVersionV1Alpha3 {
			return stdioPlan{}, fmt.Errorf("trace_context requires protocol_version %q", collector.ProtocolVersionV1Alpha3)
		}
		if err := request.TraceContext.Validate(); err != nil {
			return stdioPlan{}, err
		}
	}
	if err := rejectEmbeddedConfigSecrets(request.Config); err != nil {
		return stdioPlan{}, err
	}
	limits, err := nestedLimits(request.Config)
	if err != nil {
		return stdioPlan{}, err
	}
	claim := normalizeClaimDefaults(request.Claim)
	request.ProtocolVersion = protocol
	request.Claim = claim
	previousDigest, _, err := nestedOptionalString(request.Config, "freshness", "previousDigest")
	if err != nil {
		return stdioPlan{}, err
	}
	inputPath, inputPresent, err := nestedOptionalString(request.Config, "source", "input")
	if err != nil {
		return stdioPlan{}, err
	}
	sourceURI, hasSourceURI, err := nestedOptionalString(request.Config, "source", "sourceURI")
	if err != nil {
		return stdioPlan{}, err
	}
	plan := stdioPlan{
		request:        request,
		claim:          claim,
		protocol:       protocol,
		continuation:   request.Continuation,
		limits:         limits,
		previousDigest: strings.TrimSpace(previousDigest),
	}
	if inputPresent && strings.TrimSpace(inputPath) != "" {
		if !hasSourceURI || strings.TrimSpace(sourceURI) == "" {
			sourceURI = "https://example.invalid/source/cloudflare"
		}
		plan.inputPath = strings.TrimSpace(inputPath)
		plan.sourceURI = strings.TrimSpace(sourceURI)
		return plan, nil
	}
	return parseLiveStdioPlan(plan, request.Config, sourceURI, hasSourceURI)
}

func parseLiveStdioPlan(plan stdioPlan, config map[string]any, sourceURI string, hasSourceURI bool) (stdioPlan, error) {
	plan.liveMode = true
	accountID, _, err := nestedOptionalString(config, "account_id")
	if err != nil {
		return stdioPlan{}, err
	}
	if strings.TrimSpace(accountID) == "" {
		if suffix, ok := strings.CutPrefix(strings.TrimSpace(plan.claim.Scope.ID), "cloudflare:account:"); ok {
			accountID = suffix
		}
	}
	if strings.TrimSpace(accountID) == "" {
		return stdioPlan{}, fmt.Errorf("config \"account_id\" is required for live mode")
	}
	accountName, _, err := nestedOptionalString(config, "account_name")
	if err != nil {
		return stdioPlan{}, err
	}
	zoneIDs, err := nestedOptionalStringSlice(config, "zone_ids")
	if err != nil {
		return stdioPlan{}, err
	}
	baseURL, _, err := nestedOptionalString(config, "base_url")
	if err != nil {
		return stdioPlan{}, err
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = cloudflare.DefaultBaseURL
	}
	if _, err := transport.ParseBaseURL("cloudflare", baseURL); err != nil {
		return stdioPlan{}, err
	}
	tokenEnvName, hasTokenEnv, err := nestedOptionalString(config, "api_token_env")
	if err != nil {
		return stdioPlan{}, err
	}
	if hasTokenEnv && strings.TrimSpace(tokenEnvName) != "" && strings.TrimSpace(tokenEnvName) != cloudflareAuthEnv {
		return stdioPlan{}, fmt.Errorf("config \"api_token_env\" must be %q", cloudflareAuthEnv)
	}
	rkEnv, hasRKEnv, err := nestedOptionalString(config, "source", "redactionKeyEnv")
	if err != nil {
		return stdioPlan{}, err
	}
	if hasRKEnv && strings.TrimSpace(rkEnv) != "" && strings.TrimSpace(rkEnv) != redactionKeyEnv {
		return stdioPlan{}, fmt.Errorf("config \"source.redactionKeyEnv\" must be %q", redactionKeyEnv)
	}
	if !hasSourceURI || strings.TrimSpace(sourceURI) == "" {
		sourceURI = baseURL
	}
	plan.accountID = strings.TrimSpace(accountID)
	plan.accountName = strings.TrimSpace(accountName)
	plan.zoneIDs = zoneIDs
	plan.baseURL = strings.TrimSpace(baseURL)
	plan.sourceURI = strings.TrimSpace(sourceURI)
	return plan, nil
}

func collectStdioPlan(ctx context.Context, plan stdioPlan, lookupEnv func(string) (string, bool), metrics cloudflare.MetricsRecorder, logger *slog.Logger, tracerProvider trace.TracerProvider) (sdk.Result, string, error) {
	resumedPage := plan.continuation != nil && strings.TrimSpace(plan.continuation.Cursor) != ""
	if !plan.liveMode {
		return collectFilePlan(ctx, plan.inputPath, plan.sourceURI, plan.previousDigest, plan.claim, plan.limits, metrics, logger, resumedPage)
	}
	var token string
	if lookupEnv != nil {
		token, _ = lookupEnv(cloudflareAuthEnv)
	}
	if strings.TrimSpace(token) == "" {
		metrics.RecordClaim(ctx, "terminal", string(transport.FailureAuthDenied), 0)
		cloudflare.LogClaimOutcome(logger, ctx, "terminal", string(transport.FailureAuthDenied), 0, 0, 0)
		err := transport.NewProviderFailure("cloudflare", transport.FailureAuthDenied, true, fmt.Errorf("%s is required", cloudflareAuthEnv))
		if res, handled := cloudflare.ResultFromError(plan.claim, time.Now().UTC(), err); handled {
			return res, "", nil
		}
		return sdk.Result{}, "", err
	}
	key, err := resolveLiveRedactionKey(lookupEnv)
	if err != nil {
		metrics.RecordClaim(ctx, "terminal", string(transport.FailureTerminal), 0)
		cloudflare.LogClaimOutcome(logger, ctx, "terminal", string(transport.FailureTerminal), 0, 0, 0)
		return sdk.Result{}, "", err
	}
	client, err := cloudflare.NewClient(cloudflare.ClientConfig{
		BaseURL:        plan.baseURL,
		Token:          token,
		MaxRecords:     clientMaxRecordsForLimits(plan.limits),
		TracerProvider: tracerProvider,
	})
	if err != nil {
		return sdk.Result{}, "", err
	}
	source, err := cloudflare.NewClaimedSource(cloudflare.SourceConfig{
		CollectorInstanceID:  plan.claim.InstanceID,
		AccountID:            plan.accountID,
		AccountName:          plan.accountName,
		ZoneIDs:              plan.zoneIDs,
		SourceURI:            plan.sourceURI,
		PreviousDigest:       plan.previousDigest,
		Provider:             client,
		RedactionKey:         key,
		Limits:               plan.limits,
		Metrics:              metrics,
		Logger:               logger,
		DeferEmissionMetrics: true,
		ResumedPage:          resumedPage,
	})
	if err != nil {
		return sdk.Result{}, "", err
	}
	res, digest, err := source.Collect(ctx, plan.claim, grant.Grant{})
	if err != nil {
		if wireErrRes, handled := cloudflare.ResultFromError(plan.claim, time.Now().UTC(), err); handled {
			return wireErrRes, "", nil
		}
		return sdk.Result{}, "", err
	}
	return res, digest, nil
}

func collectFilePlan(ctx context.Context, inputPath, sourceURI, previousDigest string, claim sdk.Claim, limits collector.ResourceUse, metrics cloudflare.MetricsRecorder, logger *slog.Logger, resumedPage bool) (sdk.Result, string, error) {
	cleanPath := filepath.Clean(inputPath)
	root, err := os.OpenRoot(filepath.Dir(cleanPath))
	if err != nil {
		return sdk.Result{}, "", err
	}
	defer func() {
		_ = root.Close()
	}()
	file, err := root.Open(filepath.Base(cleanPath))
	if err != nil {
		return sdk.Result{}, "", err
	}
	defer func() {
		_ = file.Close()
	}()
	provider, err := cloudflare.LoadFixtureProvider(file)
	if err != nil {
		return sdk.Result{}, "", err
	}
	key, err := smokeRedactionKey()
	if err != nil {
		return sdk.Result{}, "", err
	}
	source, err := cloudflare.NewClaimedSource(cloudflare.SourceConfig{
		CollectorInstanceID:  claim.InstanceID,
		AccountID:            provider.AccountID(),
		SourceURI:            sourceURI,
		PreviousDigest:       previousDigest,
		Provider:             provider,
		RedactionKey:         key,
		Limits:               limits,
		Metrics:              metrics,
		Logger:               logger,
		DeferEmissionMetrics: true,
		ResumedPage:          resumedPage,
	})
	if err != nil {
		return sdk.Result{}, "", err
	}
	return source.Collect(ctx, claim, grant.Grant{})
}

func resolveLiveRedactionKey(lookup func(string) (string, bool)) (redact.Key, error) {
	if lookup == nil {
		return redact.Key{}, fmt.Errorf("live collection requires %s", redactionKeyEnv)
	}
	raw, present := lookup(redactionKeyEnv)
	if !present {
		return redact.Key{}, fmt.Errorf("live collection requires %s", redactionKeyEnv)
	}
	key, err := redact.NewKey([]byte(raw))
	if err != nil || key.IsZero() {
		return redact.Key{}, fmt.Errorf("live collection requires nonblank %s", redactionKeyEnv)
	}
	return key, nil
}

func smokeRedactionKey() (redact.Key, error) {
	return redact.NewKey([]byte("cloudflare-collector-smoke-fixture-key"))
}

func normalizeClaimDefaults(claim sdk.Claim) sdk.Claim {
	if strings.TrimSpace(claim.ComponentID) == "" {
		claim.ComponentID = collector.ComponentID
	}
	if strings.TrimSpace(claim.InstanceID) == "" {
		claim.InstanceID = "cloudflare-primary"
	}
	if strings.TrimSpace(claim.CollectorKind) == "" {
		claim.CollectorKind = collector.CollectorKind
	}
	if strings.TrimSpace(claim.SourceSystem) == "" {
		claim.SourceSystem = collector.SourceSystem
	}
	if strings.TrimSpace(claim.GenerationID) == "" {
		claim.GenerationID = "generation-1"
	}
	return claim
}

const maxConfigWalkDepth = 32

// clientMaxRecordsForLimits bounds the per-endpoint object fetch cap to match
// the claim's fact budget under additive dual-emission (up to 2 facts per
// collected object, plus 1 so ClaimedSource still detects fact-budget overflow
// instead of silently truncating). This conservative MaxRecordsPerClaim/2 + 1
// bound applies uniformly across all paginated endpoints (including
// single-emitted cloudflare_edge_rule and phase-filtered list_zone_rulesets)
// so no single paginated endpoint can exceed the claim fact budget.
func clientMaxRecordsForLimits(limits collector.ResourceUse) int {
	if limits.MaxRecordsPerClaim <= 0 {
		return 0
	}
	if limits.MaxRecordsPerClaim == math.MaxInt {
		return math.MaxInt
	}
	return limits.MaxRecordsPerClaim/2 + 1
}

func rejectEmbeddedConfigSecrets(config map[string]any) error {
	return walkConfigSecrets(config, "", 0)
}

func walkConfigSecrets(value any, path string, depth int) error {
	if depth > maxConfigWalkDepth {
		return fmt.Errorf("config nesting depth exceeds %d", maxConfigWalkDepth)
	}
	switch node := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if isForbiddenConfigSecretKey(k) {
				return fmt.Errorf("config must not embed credential key %q; pass credentials via environment", childPath)
			}
			if err := walkConfigSecrets(node[k], childPath, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for i, elem := range node {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if err := walkConfigSecrets(elem, childPath, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func isForbiddenConfigSecretKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "api_token", "token", "api_key", "secret", "password", "redaction_key":
		return true
	default:
		return false
	}
}

func nestedOptionalString(config map[string]any, keys ...string) (string, bool, error) {
	var current any = config
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			if current != nil {
				return "", true, fmt.Errorf("config %q must be an object", strings.Join(keys, "."))
			}
			return "", false, nil
		}
		current, ok = m[key]
		if !ok {
			return "", false, nil
		}
	}
	if current == nil {
		return "", false, nil
	}
	s, ok := current.(string)
	if !ok {
		return "", true, fmt.Errorf("config %q must be a string", strings.Join(keys, "."))
	}
	return s, true, nil
}

func nestedOptionalStringSlice(config map[string]any, key string) ([]string, error) {
	if config == nil {
		return nil, nil
	}
	raw, ok := config[key]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config %q must be an array of strings", key)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("config %s[%d] must be a string", key, i)
		}
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

func nestedLimits(config map[string]any) (collector.ResourceUse, error) {
	limits := collector.DefaultResourceUse()
	for _, field := range []struct {
		key    string
		target *int
	}{
		{"maxRecordsPerClaim", &limits.MaxRecordsPerClaim},
		{"maxPayloadBytes", &limits.MaxPayloadBytes},
		{"claimTimeoutSeconds", &limits.ClaimTimeoutSeconds},
		{"maxPageBytes", &limits.MaxPageBytes},
	} {
		raw, present, err := nestedOptionalNumber(config, "limits", field.key)
		if err != nil {
			return collector.ResourceUse{}, err
		}
		if present {
			*field.target = raw
		}
	}
	return limits, nil
}

func nestedOptionalNumber(config map[string]any, keys ...string) (int, bool, error) {
	var current any = config
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			if current != nil {
				return 0, true, fmt.Errorf("config %q must be an object", strings.Join(keys, "."))
			}
			return 0, false, nil
		}
		current, ok = m[key]
		if !ok {
			return 0, false, nil
		}
	}
	switch number := current.(type) {
	case nil:
		return 0, false, nil
	case float64:
		if number != float64(int(number)) || number <= 0 {
			return 0, true, fmt.Errorf("config %q must be a positive integer", strings.Join(keys, "."))
		}
		return int(number), true, nil
	default:
		return 0, true, fmt.Errorf("config %q must be a number", strings.Join(keys, "."))
	}
}
