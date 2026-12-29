// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"fmt"
	"io"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/grant"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const collectorServiceName = "eshu-collector-cloudflare"

type runOptions struct {
	cacheDir               string
	disableGlobalProviders bool
	spanProcessor          sdktrace.SpanProcessor
}

func bootstrapTelemetry(ctx context.Context, stderr io.Writer, req sdk.Request, opts runOptions) (context.Context, *sdkotel.CollectorRuntime, error) {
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
		return ctx, nil, fmt.Errorf("bootstrap collector telemetry: %w", err)
	}
	if opts.spanProcessor != nil {
		rt.TracerProvider.RegisterSpanProcessor(opts.spanProcessor)
	}
	return tracedCtx, rt, nil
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
	if runErr != nil || outcome == string(sdk.ResultTerminal) {
		desc := failureClass
		if desc == "" {
			desc = "cloudflare collection failed"
		}
		span.SetStatus(codes.Error, desc)
	}
	span.End()
}
