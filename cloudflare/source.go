// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

const (
	// FailureClassGrantDenied marks a delivered-but-invalid producer grant.
	FailureClassGrantDenied = "grant_denied"
	// FailureClassStaleGeneration marks a claim fenced by a higher token.
	FailureClassStaleGeneration = "stale_generation"
	// FailureClassFactBudgetExceeded marks a claim exceeding MaxRecordsPerClaim.
	FailureClassFactBudgetExceeded = "fact-budget-exceeded"
	// FailureClassPayloadBudgetExceeded marks a fact exceeding MaxPayloadBytes.
	FailureClassPayloadBudgetExceeded = "payload-budget-exceeded"

	defaultRateLimitRetrySeconds = 30
	defaultRetryableSeconds      = 15
)

// SourceConfig configures a ClaimedSource for one Cloudflare account claim.
type SourceConfig struct {
	CollectorInstanceID string
	AccountID           string
	AccountName         string
	ZoneIDs             []string
	SourceURI           string
	PreviousDigest      string
	Provider            AccountProvider
	RedactionKey        redact.Key
	Tracker             *GenerationTracker
	Limits              collector.ResourceUse
	Metrics             MetricsRecorder
	Logger              *slog.Logger
	Now                 func() time.Time
	// DeferEmissionMetrics delegates facts_emitted_total and non-error
	// claim outcome recording to the caller after v1alpha3 pagination completes.
	DeferEmissionMetrics bool
	// ResumedPage marks page 1+ invocations of a paged v1alpha3 claim so
	// per-generation counters (claims, warnings, redactions) are recorded once.
	ResumedPage bool
}

// ClaimedSource executes bounded Cloudflare collection for one host claim,
// validating grants, fencing tokens, budgets, digest stability, and provider errors.
type ClaimedSource struct {
	cfg SourceConfig
}

// NewClaimedSource validates cfg and returns a ClaimedSource.
func NewClaimedSource(cfg SourceConfig) (*ClaimedSource, error) {
	cfg.CollectorInstanceID = strings.TrimSpace(cfg.CollectorInstanceID)
	cfg.AccountID = strings.TrimSpace(cfg.AccountID)
	cfg.SourceURI = strings.TrimSpace(cfg.SourceURI)
	if cfg.CollectorInstanceID == "" {
		return nil, fmt.Errorf("cloudflare collector_instance_id is required")
	}
	if cfg.AccountID == "" {
		return nil, fmt.Errorf("cloudflare account_id is required")
	}
	if cfg.Provider == nil {
		return nil, fmt.Errorf("cloudflare account provider is required")
	}
	if cfg.RedactionKey.IsZero() {
		return nil, fmt.Errorf("cloudflare redaction key is required")
	}
	if cfg.SourceURI == "" {
		cfg.SourceURI = DefaultBaseURL
	}
	if cfg.Tracker == nil {
		cfg.Tracker = NewGenerationTracker()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = DiscardMetrics()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Limits.MaxRecordsPerClaim <= 0 || cfg.Limits.MaxPayloadBytes <= 0 || cfg.Limits.ClaimTimeoutSeconds <= 0 {
		defaults := collector.DefaultResourceUse()
		if cfg.Limits.MaxRecordsPerClaim <= 0 {
			cfg.Limits.MaxRecordsPerClaim = defaults.MaxRecordsPerClaim
		}
		if cfg.Limits.MaxPayloadBytes <= 0 {
			cfg.Limits.MaxPayloadBytes = defaults.MaxPayloadBytes
		}
		if cfg.Limits.ClaimTimeoutSeconds <= 0 {
			cfg.Limits.ClaimTimeoutSeconds = defaults.ClaimTimeoutSeconds
		}
		if cfg.Limits.MaxPageBytes <= 0 {
			cfg.Limits.MaxPageBytes = defaults.MaxPageBytes
		}
	}
	return &ClaimedSource{cfg: cfg}, nil
}

// Collect runs one claim against the configured Cloudflare provider and returns
// the SDK result plus its evidence digest ("cloudflare:<sha256>").
func (s *ClaimedSource) Collect(ctx context.Context, claim sdk.Claim, g grant.Grant) (sdk.Result, string, error) {
	started := s.cfg.Now().UTC()
	if !g.IsZero() {
		if err := grant.Check(g, started); err != nil {
			s.recordClaimOutcome(ctx, "terminal", FailureClassGrantDenied, 0, 0, started)
			return sdk.Result{}, "", err
		}
	}
	if err := s.validateClaim(claim); err != nil {
		s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
		return sdk.Result{}, "", err
	}
	if strings.TrimSpace(claim.FencingToken) != "" {
		token, err := strconv.ParseInt(strings.TrimSpace(claim.FencingToken), 10, 64)
		if err != nil {
			s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
			return sdk.Result{}, "", fmt.Errorf("claim fencing_token %q must be int64: %w", claim.FencingToken, err)
		}
		if err := s.cfg.Tracker.Accept(claim.Scope.ID, claim.GenerationID, token); err != nil {
			s.recordClaimOutcome(ctx, "terminal", FailureClassStaleGeneration, 0, 0, started)
			return sdk.Result{}, "", err
		}
	}

	snap, err := s.cfg.Provider.CollectAccount(ctx, CollectAccountRequest{
		AccountID:    s.cfg.AccountID,
		AccountName:  s.cfg.AccountName,
		ZoneIDs:      s.cfg.ZoneIDs,
		RedactionKey: s.cfg.RedactionKey,
	})
	if err != nil {
		failure := classifyProviderError(err)
		outcome := "retryable"
		if failure.TerminalFailure() {
			outcome = "terminal"
		}
		if s.cfg.Logger != nil {
			op := failure.FailureOperation()
			statusCode := failure.FailureStatusCode()
			if op != "" || statusCode > 0 {
				s.cfg.Logger.WarnContext(
					ctx,
					"cloudflare provider request failed",
					slog.String("operation", op),
					slog.Int("http_status", statusCode),
					slog.String("failure_class", failure.FailureClass()),
				)
			}
		}
		s.recordClaimOutcome(ctx, outcome, failure.FailureClass(), 0, 0, started)
		return sdk.Result{}, "", failure
	}

	observedAt := snap.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = s.cfg.Now().UTC()
	}
	gen, err := NewGeneration(Boundary{
		CollectorInstanceID: s.cfg.CollectorInstanceID,
		ScopeID:             claim.Scope.ID,
		GenerationID:        claim.GenerationID,
		SourceSystem:        SourceSystem,
		SourceURI:           s.cfg.SourceURI,
		ObservedAt:          observedAt,
	})
	if err != nil {
		s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
		return sdk.Result{}, "", err
	}
	if err := gen.AddAccountSnapshot(snap); err != nil {
		s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
		return sdk.Result{}, "", err
	}
	envelopes, err := gen.Build()
	if err != nil {
		s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
		return sdk.Result{}, "", err
	}
	if len(envelopes) > s.cfg.Limits.MaxRecordsPerClaim {
		s.recordClaimOutcome(ctx, "terminal", FailureClassFactBudgetExceeded, 0, 0, started)
		return terminalBudgetResult(claim, observedAt, FailureClassFactBudgetExceeded), "", nil
	}
	facts := make([]sdk.Fact, 0, len(envelopes))
	countsByKind := make(map[string]int, 8)
	redactionCount := 0
	for _, env := range envelopes {
		encoded, err := json.Marshal(env.Payload)
		if err != nil {
			s.recordClaimOutcome(ctx, "terminal", string(transport.FailureTerminal), 0, 0, started)
			return sdk.Result{}, "", fmt.Errorf("encode fact payload %q: %w", env.FactKind, err)
		}
		if len(encoded) > s.cfg.Limits.MaxPayloadBytes {
			s.recordClaimOutcome(ctx, "terminal", FailureClassPayloadBudgetExceeded, 0, 0, started)
			return terminalBudgetResult(claim, observedAt, FailureClassPayloadBudgetExceeded), "", nil
		}
		facts = append(facts, env.ToSDKFact())
		countsByKind[env.FactKind]++
		redactionCount += len(env.Redactions)
	}

	digest := DigestEvidence(envelopes)
	if s.cfg.PreviousDigest != "" && digest != "" && s.cfg.PreviousDigest == digest {
		if !s.cfg.DeferEmissionMetrics {
			s.recordClaimOutcome(ctx, string(sdk.ResultUnchanged), "", 0, 0, started)
		}
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultUnchanged,
			Claim:           claim,
			Generation: sdk.Generation{
				ID:            claim.GenerationID,
				ObservedAt:    observedAt,
				FreshnessHint: "unchanged-digest",
			},
		}, digest, nil
	}

	warningCount := gen.WarningCount()
	partial := snap.Partial || warningCount > 0
	state := sdk.ResultComplete
	latencyMS := clampLatencyMS(s.elapsedSince(started))
	statuses := []sdk.Status{{
		Class:           sdk.StatusComplete,
		FactCount:       len(facts),
		SourceLatencyMS: latencyMS,
	}}
	if partial {
		state = sdk.ResultPartial
		statuses = []sdk.Status{{
			Class:           sdk.StatusWarning,
			Partial:         true,
			WarningCount:    warningCount,
			FactCount:       len(facts),
			SourceLatencyMS: latencyMS,
		}}
	}

	if !s.cfg.ResumedPage {
		for _, w := range snap.Warnings {
			s.cfg.Metrics.RecordWarning(ctx, w.WarningKind, w.Outcome)
		}
		s.cfg.Metrics.RecordRedaction(ctx, redactionCount)
	}
	if !s.cfg.DeferEmissionMetrics {
		for kind, count := range countsByKind {
			s.cfg.Metrics.RecordFactsEmitted(ctx, kind, count)
		}
		s.recordClaimOutcome(ctx, string(state), "", len(facts), warningCount, started)
	}

	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           state,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:            claim.GenerationID,
			ObservedAt:    observedAt,
			FreshnessHint: "snapshot",
		},
		Facts:    facts,
		Statuses: statuses,
	}, digest, nil
}

func (s *ClaimedSource) recordClaimOutcome(ctx context.Context, outcome, failureClass string, factCount, warningCount int, started time.Time) {
	elapsed := s.elapsedSince(started)
	s.cfg.Metrics.RecordClaim(ctx, outcome, failureClass, elapsed)
	LogClaimOutcome(s.cfg.Logger, ctx, outcome, failureClass, factCount, warningCount, elapsed)
}

func (s *ClaimedSource) validateClaim(claim sdk.Claim) error {
	if strings.TrimSpace(claim.InstanceID) != s.cfg.CollectorInstanceID {
		return fmt.Errorf("claim instance_id %q does not match source %q", claim.InstanceID, s.cfg.CollectorInstanceID)
	}
	if claim.CollectorKind != "" && claim.CollectorKind != CollectorKind {
		return fmt.Errorf("cloudflare source cannot collect %q claims", claim.CollectorKind)
	}
	if claim.SourceSystem != SourceSystem {
		return fmt.Errorf("cloudflare source cannot collect %q source_system claims", claim.SourceSystem)
	}
	if strings.TrimSpace(claim.GenerationID) == "" {
		return fmt.Errorf("claim generation_id is required")
	}
	return nil
}

func (s *ClaimedSource) elapsedSince(started time.Time) time.Duration {
	d := s.cfg.Now().UTC().Sub(started)
	if d < 0 {
		return 0
	}
	return d
}

func classifyProviderError(err error) transport.ProviderFailure {
	return transport.ClassifyProviderFailure("cloudflare", err, transport.StatusPolicy{
		AuthDeniedClass: transport.FailureAuthDenied,
		NotFoundClass:   transport.FailureNotFound,
	}, transport.FailureRetryable)
}

// ResultFromError translates classified grant, fencing, and provider failures
// into SDK ResultTerminal or ResultRetryable wire payloads when appropriate.
func ResultFromError(claim sdk.Claim, observedAt time.Time, err error) (sdk.Result, bool) {
	if err == nil {
		return sdk.Result{}, false
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	if errors.Is(err, grant.ErrDenied) {
		return terminalBudgetResult(claim, observedAt, FailureClassGrantDenied), true
	}
	if errors.Is(err, ErrStaleGeneration) {
		return terminalBudgetResult(claim, observedAt, FailureClassStaleGeneration), true
	}
	var failure transport.ProviderFailure
	if errors.As(err, &failure) {
		if failure.TerminalFailure() {
			return terminalBudgetResult(claim, observedAt, failure.FailureClass()), true
		}
		retryAfterSec := int(failure.RetryAfterDelay().Seconds())
		if retryAfterSec <= 0 {
			if failure.FailureClass() == string(transport.FailureRateLimited) {
				retryAfterSec = defaultRateLimitRetrySeconds
			} else {
				retryAfterSec = defaultRetryableSeconds
			}
		}
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultRetryable,
			Claim:           claim,
			Generation: sdk.Generation{
				ID:         claim.GenerationID,
				ObservedAt: observedAt,
			},
			Statuses: []sdk.Status{{
				Class:             sdk.StatusFailure,
				FailureClass:      failure.FailureClass(),
				RetryAfterSeconds: retryAfterSec,
			}},
		}, true
	}
	return sdk.Result{}, false
}

func terminalBudgetResult(claim sdk.Claim, observedAt time.Time, failureClass string) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultTerminal,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:         claim.GenerationID,
			ObservedAt: observedAt,
		},
		Statuses: []sdk.Status{{
			Class:        sdk.StatusFailure,
			FailureClass: failureClass,
		}},
	}
}

func clampLatencyMS(d time.Duration) int {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	if ms > 1<<31-1 {
		return 1<<31 - 1
	}
	return int(ms)
}
