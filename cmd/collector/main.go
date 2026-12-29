// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/health"
	"github.com/eshu-hq/eshu-sdk/collector/seed"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	cloudflareAuthEnv = "CLOUDFLARE_API_TOKEN"
	redactionKeyEnv   = "ESHU_CLOUDFLARE_REDACTION_KEY"
)

func main() {
	if err := runWithOptions(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.LookupEnv, runOptions{
		cacheDir: defaultPageCacheDir(),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "collector: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, lookupEnv func(string) (string, bool)) error {
	return runWithOptions(args, stdin, stdout, stderr, lookupEnv, runOptions{
		cacheDir:               defaultPageCacheDir(),
		disableGlobalProviders: true,
	})
}

func runWithCacheDir(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, lookupEnv func(string) (string, bool), cacheDir string) error {
	return runWithOptions(args, stdin, stdout, stderr, lookupEnv, runOptions{
		cacheDir:               cacheDir,
		disableGlobalProviders: true,
	})
}

func runWithOptions(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, lookupEnv func(string) (string, bool), opts runOptions) error {
	cacheDir := opts.cacheDir
	if cacheDir == "" {
		cacheDir = defaultPageCacheDir()
	}
	if len(args) > 0 && args[0] == "seed" {
		var getenv func(string) string
		if lookupEnv != nil {
			getenv = func(k string) string {
				v, _ := lookupEnv(k)
				return v
			}
		}
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("seed: resolve own executable: %w", err)
		}
		return seed.Run(args[1:], stdout, getenv, executable, collector.ManifestYAML)
	}
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "testdata/complete.json", "Cloudflare fixture JSON input file")
	sourceURI := flags.String("source-uri", "https://example.invalid/source/cloudflare", "credential-free source URI")
	previousDigest := flags.String("previous-digest", "", "previous report digest for unchanged detection")
	maxRecords := flags.Int("max-records", 0, "max records per claim (0 selects the default bound)")
	maxPayloadBytes := flags.Int("max-payload-bytes", 0, "max payload bytes per fact (0 selects the default bound)")
	claimTimeoutSeconds := flags.Int("claim-timeout-seconds", 0, "claim timeout in seconds (0 selects the default bound)")
	maxPageBytes := flags.Int("max-page-bytes", 0, "max result page bytes on v1alpha3 output (0 selects the default bound)")
	sdkStdio := flags.Bool("sdk-stdio", false, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *maxRecords < 0 || *maxPayloadBytes < 0 || *claimTimeoutSeconds < 0 || *maxPageBytes < 0 {
		return fmt.Errorf("limits must be non-negative (0 selects defaults)")
	}
	limits := collector.DefaultResourceUse()
	if *maxRecords > 0 {
		limits.MaxRecordsPerClaim = *maxRecords
	}
	if *maxPayloadBytes > 0 {
		limits.MaxPayloadBytes = *maxPayloadBytes
	}
	if *claimTimeoutSeconds > 0 {
		limits.ClaimTimeoutSeconds = *claimTimeoutSeconds
	}
	if *maxPageBytes > 0 {
		limits.MaxPageBytes = *maxPageBytes
	}
	limits.MaxPageBytes = int(collector.ClampMaxPageBytes(int64(limits.MaxPageBytes)))

	monitor := health.NewMonitor(collector.DefaultResourceUse())
	started := time.Now().UTC()
	var plan stdioPlan
	var req sdk.Request
	emitProtocol := sdk.ProtocolVersionV1Alpha1
	var emitContinuation *collector.PageContinuation
	var liveCacheScope string
	var liveMode bool
	var err error
	if *sdkStdio {
		plan, err = parseSDKStdio(stdin)
		if err != nil {
			monitor.SetResource(limits)
			monitor.ObserveFailure(stdio.FirstLine(err.Error()))
			h, resource := monitor.Snapshot()
			logHealth(stderr, h, resource)
			return err
		}
		plan.limits.MaxPageBytes = int(collector.ClampMaxPageBytes(int64(plan.limits.MaxPageBytes)))
		limits = plan.limits
		emitProtocol = plan.protocol
		emitContinuation = plan.continuation
		liveMode = plan.liveMode
		liveCacheScope = plan.claim.Scope.ID
		req = plan.request
	} else {
		req = sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           demoClaim(),
		}
	}

	baseCtx := opts.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	tracedCtx, rt, bootstrapErr := bootstrapTelemetry(baseCtx, stderr, req, opts)
	if bootstrapErr != nil {
		monitor.SetResource(limits)
		monitor.ObserveFailure(stdio.FirstLine(bootstrapErr.Error()))
		h, resource := monitor.Snapshot()
		logHealth(stderr, h, resource)
		return bootstrapErr
	}
	shutdownCtx := context.WithoutCancel(tracedCtx)
	defer func() {
		_ = rt.Shutdown(shutdownCtx)
	}()

	var metrics cloudflare.MetricsRecorder
	var metricsErr error
	if opts.newMetrics != nil {
		metrics, metricsErr = opts.newMetrics(rt.MeterProvider)
	} else {
		metrics, metricsErr = cloudflare.NewOTELMetrics(rt.MeterProvider)
	}
	if metricsErr != nil {
		metricsErr = fmt.Errorf("initialize cloudflare metrics: %w", metricsErr)
		monitor.SetResource(limits)
		monitor.ObserveFailure(stdio.FirstLine(metricsErr.Error()))
		h, resource := monitor.Snapshot()
		logHealth(stderr, h, resource)
		return metricsErr
	}
	logger := rt.Logger

	mode := "fixture"
	if liveMode {
		mode = "live"
	}
	resumedPage := emitContinuation != nil && strings.TrimSpace(emitContinuation.Cursor) != ""
	collectCtx, collectSpan := rt.Tracer(cloudflare.InstrumentationName).Start(
		tracedCtx,
		cloudflare.SpanCollect,
		trace.WithAttributes(
			attribute.String("cloudflare.mode", mode),
			attribute.String("cloudflare.protocol", emitProtocol),
			attribute.Bool("cloudflare.resumed_page", resumedPage),
		),
	)
	shutdownCtx = context.WithoutCancel(collectCtx)

	var result sdk.Result
	var outcomeDigest string
	var resumeCacheKey string
	var cacheHit bool
	if *sdkStdio {
		if liveMode && emitProtocol == collector.ProtocolVersionV1Alpha3 && resumedPage {
			if key, ok := collector.CursorCacheKey(liveCacheScope, emitContinuation.Cursor); ok {
				resumeCacheKey = key
				if cachedRes, cachedDigest, hit := loadPagedGeneration(collectCtx, cacheDir, key, logger); hit &&
					claimsEqual(cachedRes.Claim, plan.claim) &&
					cachedRes.Generation.ID == plan.claim.GenerationID {
					result = cachedRes
					outcomeDigest = cachedDigest
					cacheHit = true
				}
			}
		}
		if !cacheHit {
			result, outcomeDigest, err = runCollectWithTimeout(collectCtx, func(ctx context.Context) (sdk.Result, string, error) {
				return collectStdioPlan(ctx, plan, lookupEnv, metrics, logger, rt.TracerProvider)
			}, limits)
		}
	} else {
		result, outcomeDigest, err = runCollectWithTimeout(collectCtx, func(ctx context.Context) (sdk.Result, string, error) {
			return collectFilePlan(ctx, *inputPath, *sourceURI, *previousDigest, req.Claim, limits, metrics, logger, false)
		}, limits)
	}

	prePagingSucceeded := err == nil
	prePagingFinal := result.State == sdk.ResultTerminal || result.State == sdk.ResultRetryable
	prePagingWarnings := 0
	for _, st := range result.Statuses {
		prePagingWarnings += st.WarningCount
	}
	fullResult := result
	var page *collector.ResultPage
	if err == nil {
		result, page, err = collector.PaginateResult(result, emitProtocol, emitContinuation, int64(limits.MaxPageBytes))
	}
	if err == nil && liveMode && emitProtocol == collector.ProtocolVersionV1Alpha3 && page != nil {
		if !cacheHit && page.More && page.Cursor != "" {
			if key, ok := collector.CursorCacheKey(liveCacheScope, page.Cursor); ok {
				savePagedGeneration(collectCtx, cacheDir, key, fullResult, outcomeDigest, time.Now().UTC(), logger)
			}
		} else if emitContinuation != nil && !page.More && resumeCacheKey != "" {
			deletePagedGeneration(cacheDir, resumeCacheKey)
		}
	}
	recordPostPagingTelemetry(collectCtx, metrics, logger, result, page, prePagingWarnings, emitContinuation, prePagingSucceeded, prePagingFinal, err, time.Since(started))

	var outputBytes []byte
	if err == nil {
		result.Telemetry = collectTelemetryDelta(collectCtx, rt, logger)
		capBytes := effectiveStdoutLimitBytes(page, limits, opts.maxResultBytes)
		outputBytes, err = marshalResultWithinCap(collectCtx, result, page, !*sdkStdio && page == nil, capBytes, logger)
	}

	spanOutcome := string(result.State)
	spanFailureClass := ""
	if err != nil {
		spanOutcome = "error"
	} else if result.State == sdk.ResultTerminal || result.State == sdk.ResultRetryable {
		spanFailureClass = stdio.TerminalCause(result)
	}
	spanFactCount := len(result.Facts)
	if page != nil && page.TotalFacts > 0 {
		spanFactCount = page.TotalFacts
	}
	finishCollectSpan(collectSpan, spanOutcome, spanFailureClass, spanFactCount, prePagingWarnings, cacheHit, err)

	monitor.SetResource(limits)
	if err != nil {
		monitor.ObserveFailure(stdio.FirstLine(err.Error()))
		h, resource := monitor.Snapshot()
		logHealth(stderr, h, resource)
		return err
	}

	digest := healthDigest(outcomeDigest, result, page)
	switch result.State {
	case sdk.ResultTerminal:
		monitor.ObserveFailure(stdio.TerminalCause(result))
	case sdk.ResultRetryable:
		monitor.ObserveRetry(stdio.TerminalCause(result))
	default:
		if digest != "" {
			monitor.ObserveSuccess(digest, time.Now().UTC())
		}
	}
	h, resource := monitor.Snapshot()
	logHealth(stderr, h, resource)

	_, err = stdout.Write(outputBytes)
	return err
}

func runCollectWithTimeout(parent context.Context, work func(context.Context) (sdk.Result, string, error), limits collector.ResourceUse) (sdk.Result, string, error) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := time.Duration(limits.ClaimTimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	type outcome struct {
		result sdk.Result
		digest string
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		res, dig, err := work(ctx)
		done <- outcome{result: res, digest: dig, err: err}
	}()
	select {
	case finished := <-done:
		return finished.result, finished.digest, finished.err
	case <-ctx.Done():
		return sdk.Result{}, "", fmt.Errorf("claim wall-time bound of %d seconds exceeded", limits.ClaimTimeoutSeconds)
	}
}

func logHealth(stderr io.Writer, h health.Health, resource collector.ResourceUse) {
	line, err := json.Marshal(map[string]any{"health": h, "resource": resource})
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(stderr, "collector health: %s\n", line)
}

func healthDigest(outcomeDigest string, result sdk.Result, page *collector.ResultPage) string {
	if result.State == sdk.ResultTerminal || result.State == sdk.ResultUnchanged || result.State == sdk.ResultRetryable {
		return ""
	}
	if page != nil && page.More {
		return ""
	}
	return outcomeDigest
}

func recordPostPagingTelemetry(
	ctx context.Context,
	metrics cloudflare.MetricsRecorder,
	logger *slog.Logger,
	result sdk.Result,
	page *collector.ResultPage,
	totalWarnings int,
	continuation *collector.PageContinuation,
	prePagingSucceeded bool,
	prePagingFinal bool,
	pagingErr error,
	elapsed time.Duration,
) {
	if !prePagingSucceeded || prePagingFinal {
		return
	}
	if pagingErr != nil {
		metrics.RecordClaim(ctx, "terminal", "paging-error", elapsed)
		cloudflare.LogClaimOutcome(logger, ctx, "terminal", "paging-error", 0, 0, elapsed)
		return
	}
	if result.State == sdk.ResultTerminal {
		cause := stdio.TerminalCause(result)
		metrics.RecordClaim(ctx, "terminal", cause, elapsed)
		cloudflare.LogClaimOutcome(logger, ctx, "terminal", cause, 0, 0, elapsed)
		return
	}
	countsByKind := make(map[string]int, 8)
	for _, fact := range result.Facts {
		countsByKind[fact.Kind]++
	}
	for kind, count := range countsByKind {
		metrics.RecordFactsEmitted(ctx, kind, count)
	}
	isResume := continuation != nil && continuation.Cursor != ""
	if isResume {
		return
	}
	totalFacts := len(result.Facts)
	if page != nil && page.TotalFacts > 0 {
		totalFacts = page.TotalFacts
	}
	metrics.RecordClaim(ctx, string(result.State), "", elapsed)
	cloudflare.LogClaimOutcome(logger, ctx, string(result.State), "", totalFacts, totalWarnings, elapsed)
}

func demoClaim() sdk.Claim {
	now := time.Now().UTC()
	return sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "cloudflare-primary",
		CollectorKind: collector.CollectorKind,
		SourceSystem:  collector.SourceSystem,
		Scope:         sdk.Scope{ID: "cloudflare:account:acct-example-001", Kind: "cloudflare_account"},
		SourceRunID:   "run-1",
		GenerationID:  "generation-1",
		WorkItemID:    "work-1",
		FencingToken:  "1",
		Attempt:       1,
		Deadline:      now.Add(time.Hour),
		ConfigHandle:  "component-config:cloudflare",
	}
}
