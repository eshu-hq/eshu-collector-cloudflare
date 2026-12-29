// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const (
	collectorServiceName = "eshu-collector-cloudflare"
	bootstrapErrMessage  = "bootstrap collector telemetry: invalid telemetry configuration"
)

type runOptions struct {
	ctx                    context.Context
	cacheDir               string
	disableGlobalProviders bool
	spanProcessor          sdktrace.SpanProcessor
	maxResultBytes         int64
	newMetrics             func(metric.MeterProvider) (cloudflare.MetricsRecorder, error)
}

func bootstrapTelemetry(ctx context.Context, stderr io.Writer, req sdk.Request, opts runOptions) (context.Context, *sdkotel.CollectorRuntime, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tracedCtx, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName:            collectorServiceName,
		ServiceNamespace:       telemetrycontract.DefaultServiceNamespace,
		ServiceVersion:         grant.Version,
		Component:              collector.ComponentID,
		RuntimeRole:            "collector",
		LogWriter:              stderr,
		DisableGlobalProviders: opts.disableGlobalProviders,
	}, req)
	if err != nil {
		return ctx, nil, errors.New(bootstrapErrMessage)
	}
	if opts.spanProcessor != nil {
		rt.TracerProvider.RegisterSpanProcessor(opts.spanProcessor)
	}
	return tracedCtx, rt, nil
}

func collectTelemetryDelta(ctx context.Context, rt *sdkotel.CollectorRuntime, logger *slog.Logger) *sdk.Telemetry {
	if rt == nil {
		return nil
	}
	collectCtx := context.WithoutCancel(ctx)
	tel, err := rt.CollectTelemetry(collectCtx)
	if err != nil {
		if logger != nil {
			logger.WarnContext(collectCtx, "failed to collect telemetry delta", slog.Any("error", err))
		}
		return nil
	}
	return tel
}

func effectiveStdoutLimitBytes(page *collector.ResultPage, limits collector.ResourceUse, override int64) int64 {
	capBytes := collector.DefaultStdoutLimitBytes
	if override > 0 {
		capBytes = override
	}
	if page != nil && limits.MaxPageBytes > 0 {
		pageCap := int64(limits.MaxPageBytes) + collector.PageEnvelopeHeadroomBytes
		if pageCap < capBytes {
			capBytes = pageCap
		}
	}
	return capBytes
}

func marshalResultWithinCap(
	ctx context.Context,
	result sdk.Result,
	page *collector.ResultPage,
	indent bool,
	capBytes int64,
	logger *slog.Logger,
) ([]byte, error) {
	raw, err := marshalWireDocument(result, page, indent)
	if err != nil {
		return nil, err
	}
	if result.Telemetry != nil && capBytes > 0 && int64(len(raw)) > capBytes {
		withTelemetryBytes := len(raw)
		result.Telemetry = nil
		rawWithoutTelemetry, reErr := marshalWireDocument(result, page, indent)
		if reErr != nil {
			return nil, reErr
		}
		if logger != nil {
			logger.WarnContext(
				context.WithoutCancel(ctx),
				"dropping collector telemetry to stay within stdout byte cap",
				slog.String("reason", "stdout_byte_cap_exceeded"),
				slog.Int("with_telemetry_bytes", withTelemetryBytes),
				slog.Int("without_telemetry_bytes", len(rawWithoutTelemetry)),
				slog.Int64("cap_bytes", capBytes),
			)
		}
		return rawWithoutTelemetry, nil
	}
	return raw, nil
}

func marshalWireDocument(result sdk.Result, page *collector.ResultPage, indent bool) ([]byte, error) {
	var doc any = result
	if page != nil {
		doc = collector.PagedResult{Result: result, Page: page}
	}
	var (
		raw []byte
		err error
	)
	if indent {
		raw, err = json.MarshalIndent(doc, "", "  ")
	} else {
		raw, err = json.Marshal(doc)
	}
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func finishCollectSpan(span trace.Span, outcome, failureClass string, factCount, warningCount int, cacheHit bool, runErr error) {
	if span == nil {
		return
	}
	attrs := []attribute.KeyValue{
		attribute.String("cloudflare.outcome", outcome),
		attribute.Int("cloudflare.fact_count", factCount),
		attribute.Int("cloudflare.warning_count", warningCount),
		attribute.Bool("cloudflare.cache_hit", cacheHit),
	}
	if failureClass != "" {
		attrs = append(attrs, attribute.String("cloudflare.failure_class", failureClass))
	}
	span.SetAttributes(attrs...)
	if runErr != nil || outcome == string(sdk.ResultTerminal) || outcome == string(sdk.ResultRetryable) {
		desc := failureClass
		if desc == "" {
			desc = "cloudflare collection failed"
		}
		span.SetStatus(codes.Error, desc)
	}
	span.End()
}
