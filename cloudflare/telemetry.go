// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	// InstrumentationName identifies the OpenTelemetry meter and tracer scope for
	// Cloudflare collector signals.
	InstrumentationName = "github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	// SpanCollect names the root invocation span for a Cloudflare claim run.
	SpanCollect = "cloudflare.collect"
	// SpanAPI names a bounded outbound Cloudflare REST API v4 request span.
	SpanAPI = "cloudflare.api"

	metricLabelOther = "other"
)

var claimDurationBucketBounds = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}

// MetricsRecorder records bounded-label operator telemetry for Cloudflare claims.
// All attribute values are bounded enums (fact kind, warning kind, failure class,
// outcome), never account IDs, zone names, URLs, or credentials.
type MetricsRecorder interface {
	RecordClaim(ctx context.Context, outcome, failureClass string, elapsed time.Duration)
	RecordFactsEmitted(ctx context.Context, factKind string, count int)
	RecordWarning(ctx context.Context, warningKind, outcome string)
	RecordRedaction(ctx context.Context, count int)
}

type noopMetricsRecorder struct{}

func (noopMetricsRecorder) RecordClaim(context.Context, string, string, time.Duration) {}
func (noopMetricsRecorder) RecordFactsEmitted(context.Context, string, int)            {}
func (noopMetricsRecorder) RecordWarning(context.Context, string, string)              {}
func (noopMetricsRecorder) RecordRedaction(context.Context, int)                       {}

// DiscardMetrics returns a no-op MetricsRecorder.
func DiscardMetrics() MetricsRecorder {
	return noopMetricsRecorder{}
}

// OTELMetrics records bounded OpenTelemetry instruments under eshu_dp_cloudflare_.
type OTELMetrics struct {
	claimsTotal    metric.Int64Counter
	factsTotal     metric.Int64Counter
	warningsTotal  metric.Int64Counter
	redactions     metric.Int64Counter
	claimDurationS metric.Float64Histogram
}

// NewOTELMetrics registers bounded Cloudflare collector metrics on provider.
// When provider is nil, otel.GetMeterProvider() is used.
func NewOTELMetrics(provider metric.MeterProvider) (*OTELMetrics, error) {
	if provider == nil {
		provider = otel.GetMeterProvider()
	}
	meter := provider.Meter(InstrumentationName)
	claimsTotal, err := meter.Int64Counter(
		"eshu_dp_cloudflare_claims_total",
		metric.WithDescription("Total Cloudflare claims processed by outcome and failure class"),
	)
	if err != nil {
		return nil, fmt.Errorf("create claims_total metric: %w", err)
	}
	factsTotal, err := meter.Int64Counter(
		"eshu_dp_cloudflare_facts_emitted_total",
		metric.WithDescription("Total Cloudflare facts emitted by fact kind"),
	)
	if err != nil {
		return nil, fmt.Errorf("create facts_emitted_total metric: %w", err)
	}
	warningsTotal, err := meter.Int64Counter(
		"eshu_dp_cloudflare_warnings_total",
		metric.WithDescription("Total Cloudflare partial collection warnings by kind and outcome"),
	)
	if err != nil {
		return nil, fmt.Errorf("create warnings_total metric: %w", err)
	}
	redactions, err := meter.Int64Counter(
		"eshu_dp_cloudflare_redactions_total",
		metric.WithDescription("Total sensitive fields redacted or fingerprinted prior to emission"),
	)
	if err != nil {
		return nil, fmt.Errorf("create redactions_total metric: %w", err)
	}
	claimDurationS, err := meter.Float64Histogram(
		"eshu_dp_cloudflare_claim_duration_seconds",
		metric.WithDescription("Cloudflare claim collection duration in seconds"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(claimDurationBucketBounds...),
	)
	if err != nil {
		return nil, fmt.Errorf("create claim_duration_seconds metric: %w", err)
	}
	return &OTELMetrics{
		claimsTotal:    claimsTotal,
		factsTotal:     factsTotal,
		warningsTotal:  warningsTotal,
		redactions:     redactions,
		claimDurationS: claimDurationS,
	}, nil
}

// RecordClaim increments claim counter and observes claim duration with bounded labels.
func (m *OTELMetrics) RecordClaim(ctx context.Context, outcome, failureClass string, elapsed time.Duration) {
	if m == nil {
		return
	}
	normOutcome := normalizeClaimOutcome(outcome)
	normFailure := normalizeFailureClass(failureClass)
	attrs := metric.WithAttributes(
		attribute.String("outcome", normOutcome),
		attribute.String("failure_class", normFailure),
	)
	m.claimsTotal.Add(ctx, 1, attrs)
	if elapsed >= 0 {
		m.claimDurationS.Record(ctx, elapsed.Seconds(), metric.WithAttributes(attribute.String("outcome", normOutcome)))
	}
}

// RecordFactsEmitted increments fact emission counter by fact kind.
func (m *OTELMetrics) RecordFactsEmitted(ctx context.Context, factKind string, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.factsTotal.Add(ctx, int64(count), metric.WithAttributes(attribute.String("fact_kind", normalizeFactKind(factKind))))
}

// RecordWarning increments partial warning counter by warning kind and outcome.
func (m *OTELMetrics) RecordWarning(ctx context.Context, warningKind, outcome string) {
	if m == nil {
		return
	}
	m.warningsTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String("warning_kind", normalizeWarningKind(warningKind)),
		attribute.String("outcome", normalizeWarningOutcome(outcome)),
	))
}

func normalizeClaimOutcome(outcome string) string {
	switch outcome {
	case "complete", "partial", "unchanged", "retryable", "terminal":
		return outcome
	default:
		return metricLabelOther
	}
}

func normalizeFailureClass(class string) string {
	switch class {
	case "",
		string(transport.FailureAuthDenied),
		string(transport.FailurePermissionHidden),
		string(transport.FailureNotFound),
		string(transport.FailureDeleted),
		string(transport.FailureArchived),
		string(transport.FailureRateLimited),
		string(transport.FailureRetryable),
		string(transport.FailureTerminal),
		FailureClassGrantDenied,
		FailureClassStaleGeneration,
		FailureClassFactBudgetExceeded,
		FailureClassPayloadBudgetExceeded,
		collector.FailureClassPageBudgetExceeded,
		"paging-error",
		"claim-terminal":
		return class
	default:
		return metricLabelOther
	}
}

func normalizeFactKind(kind string) string {
	switch kind {
	case factschema.FactKindCloudflareZone,
		factschema.FactKindCloudflareDNSRecord,
		factschema.FactKindCloudflareWAFRuleset,
		factschema.FactKindCloudflareEdgeRule,
		factschema.FactKindCloudflareZeroTrustTunnel,
		factschema.FactKindCloudflareAccessApp,
		factschema.FactKindCloudflareLogpushJob,
		factschema.FactKindCloudflareCollectionWarning,
		factschema.FactKindCloudResource,
		factschema.FactKindCloudDNSRecord,
		factschema.FactKindCloudWarning:
		return kind
	default:
		return metricLabelOther
	}
}

func isAllowedWarningKind(kind string) bool {
	switch kind {
	case "permission_denied", "unsupported", "truncated":
		return true
	default:
		return false
	}
}

func normalizeWarningKind(kind string) string {
	if isAllowedWarningKind(kind) {
		return kind
	}
	return metricLabelOther
}

func isAllowedWarningOutcome(outcome string) bool {
	switch outcome {
	case "permission_hidden", "unsupported", "truncated":
		return true
	default:
		return false
	}
}

func normalizeWarningOutcome(outcome string) string {
	if isAllowedWarningOutcome(outcome) {
		return outcome
	}
	return metricLabelOther
}

// RecordRedaction increments the redaction counter.
func (m *OTELMetrics) RecordRedaction(ctx context.Context, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.redactions.Add(ctx, int64(count))
}

// LogClaimOutcome emits one structured secret-free claim completion log line.
func LogClaimOutcome(logger *slog.Logger, ctx context.Context, outcome, failureClass string, factCount int, warningCount int, elapsed time.Duration) {
	if logger == nil {
		return
	}
	logger.InfoContext(
		ctx,
		"cloudflare claim collected",
		slog.String("outcome", outcome),
		slog.String("failure_class", failureClass),
		slog.Int("fact_count", factCount),
		slog.Int("warning_count", warningCount),
		slog.Int64("duration_ms", elapsed.Milliseconds()),
	)
}
