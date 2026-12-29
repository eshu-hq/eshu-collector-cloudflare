// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-collector-cloudflare/cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestStdoutByteCapDropsTelemetryAndPreservesFacts(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	for _, tc := range []struct {
		name     string
		protocol string
		wantPage bool
	}{
		{name: "v1alpha1 single-shot", protocol: sdk.ProtocolVersionV1Alpha1, wantPage: false},
		{name: "v1alpha3 paged", protocol: collector.ProtocolVersionV1Alpha3, wantPage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := sdk.Request{
				ProtocolVersion: tc.protocol,
				Claim:           demoClaim(),
				Config:          map[string]any{"source": map[string]any{"input": fixture}},
			}
			runOnce := func(maxResultBytes int64) (bytes.Buffer, bytes.Buffer) {
				var stdin, stdout, stderr bytes.Buffer
				if err := json.NewEncoder(&stdin).Encode(req); err != nil {
					t.Fatal(err)
				}
				if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, nil, runOptions{
					cacheDir:               filepath.Join(t.TempDir(), "cache"),
					disableGlobalProviders: true,
					maxResultBytes:         maxResultBytes,
				}); err != nil {
					t.Fatalf("runWithOptions(cap=%d) error = %v\nstderr=%s", maxResultBytes, err, stderr.String())
				}
				return stdout, stderr
			}

			// Baseline run with default cap includes Result.Telemetry.
			baseOut, _ := runOnce(0)
			baseRes := assertStrictPureJSONStdout(t, baseOut.Bytes())
			if baseRes.Telemetry == nil {
				t.Fatal("baseline Result.Telemetry = nil, want populated")
			}
			if len(baseRes.Facts) != 12 {
				t.Fatalf("baseline facts = %d, want 12", len(baseRes.Facts))
			}
			if tc.wantPage && baseRes.Page == nil {
				t.Fatal("baseline v1alpha3 Page = nil")
			}

			// Compute exact encoded size without Telemetry and choose a cap strictly between
			// without-telemetry and with-telemetry so Telemetry pushes the wire document over cap.
			noTelRes := baseRes.Result
			noTelRes.Telemetry = nil
			noTelBytes, err := marshalWireDocument(noTelRes, baseRes.Page, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(baseOut.Bytes()) <= len(noTelBytes) {
				t.Fatalf("expected telemetry to add bytes: with=%d without=%d", len(baseOut.Bytes()), len(noTelBytes))
			}
			nearCap := int64(len(noTelBytes) + (len(baseOut.Bytes())-len(noTelBytes))/2)

			cappedOut, cappedErr := runOnce(nearCap)
			if int64(cappedOut.Len()) > nearCap {
				t.Fatalf("capped stdout len=%d exceeds nearCap=%d", cappedOut.Len(), nearCap)
			}
			cappedRes := assertStrictPureJSONStdout(t, cappedOut.Bytes())
			if cappedRes.Telemetry != nil {
				t.Fatalf("capped Result.Telemetry = %+v, want nil", cappedRes.Telemetry)
			}
			if len(cappedRes.Facts) != len(baseRes.Facts) {
				t.Fatalf("capped facts = %d, want %d (facts must survive)", len(cappedRes.Facts), len(baseRes.Facts))
			}
			if tc.wantPage && (cappedRes.Page == nil || cappedRes.Page.TotalFacts != len(baseRes.Facts)) {
				t.Fatalf("capped v1alpha3 page = %+v, want TotalFacts=%d", cappedRes.Page, len(baseRes.Facts))
			}

			var sawWarn bool
			for _, line := range strings.Split(cappedErr.String(), "\n") {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(trimmed, "{") {
					continue
				}
				var entry map[string]any
				if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
					t.Fatalf("invalid JSON log line: %v", err)
				}
				if entry["message"] == "dropping collector telemetry to stay within stdout byte cap" {
					sawWarn = true
					if entry["severity_text"] != "WARN" {
						t.Errorf("drop telemetry log severity_text = %v, want WARN", entry["severity_text"])
					}
					if entry["reason"] != "stdout_byte_cap_exceeded" {
						t.Errorf("drop telemetry log reason = %v, want stdout_byte_cap_exceeded", entry["reason"])
					}
					if entry["with_telemetry_bytes"] == nil || entry["without_telemetry_bytes"] == nil || entry["cap_bytes"] == nil {
						t.Errorf("drop telemetry log missing byte counts: %+v", entry)
					}
					if strings.Contains(trimmed, "example.com") || strings.Contains(trimmed, "zone-example-001") {
						t.Errorf("drop telemetry WARN leaked fact payload: %s", trimmed)
					}
				}
			}
			if !sawWarn {
				t.Fatalf("stderr missing canonical WARN for dropped telemetry:\n%s", cappedErr.String())
			}
		})
	}
}

func TestCanceledContextStillCollectsTelemetryAndShutsDown(t *testing.T) {
	t.Parallel()

	// Part A: collectTelemetryDelta and rt.Shutdown succeed even after collectCtx is canceled.
	parentCtx, cancel := context.WithCancel(context.Background())
	recorder := tracetest.NewSpanRecorder()
	var stderr bytes.Buffer
	tracedCtx, rt, err := bootstrapTelemetry(parentCtx, &stderr, sdk.Request{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
	}, runOptions{
		disableGlobalProviders: true,
		spanProcessor:          recorder,
	})
	if err != nil {
		t.Fatalf("bootstrapTelemetry() error = %v", err)
	}
	metrics, err := cloudflare.NewOTELMetrics(rt.MeterProvider)
	if err != nil {
		t.Fatalf("NewOTELMetrics() error = %v", err)
	}
	collectCtx, span := rt.Tracer(cloudflare.InstrumentationName).Start(tracedCtx, cloudflare.SpanCollect)
	metrics.RecordClaim(collectCtx, "complete", "", 25*time.Millisecond)

	// Cancel parent context before telemetry collection and shutdown.
	cancel()
	if collectCtx.Err() == nil {
		t.Fatal("collectCtx.Err() = nil after cancel()")
	}

	tel := collectTelemetryDelta(collectCtx, rt, rt.Logger)
	if tel == nil {
		t.Fatalf("collectTelemetryDelta(canceled ctx) = nil, want populated telemetry (stderr=%s)", stderr.String())
	}
	if err := tel.Validate(); err != nil {
		t.Fatalf("collected telemetry Validate() error = %v", err)
	}
	if len(tel.Counters) == 0 || len(tel.Histograms) == 0 {
		t.Fatalf("collected telemetry missing counters/histograms: %+v", tel)
	}
	span.End()
	if err := rt.Shutdown(context.WithoutCancel(collectCtx)); err != nil {
		t.Fatalf("rt.Shutdown(WithoutCancel) error = %v", err)
	}
	if len(recorder.Ended()) != 1 {
		t.Fatalf("ended spans after shutdown = %d, want 1", len(recorder.Ended()))
	}
	if strings.Contains(stderr.String(), "telemetry shutdown") {
		t.Fatalf("unexpected shutdown warning with WithoutCancel:\n%s", stderr.String())
	}

	// Part B: runWithOptions with an already-canceled context still flushes spans cleanly on Shutdown.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	runRecorder := tracetest.NewSpanRecorder()
	var stdout, runStderr bytes.Buffer
	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	if err := runWithOptions([]string{"--input", fixture}, strings.NewReader(""), &stdout, &runStderr, nil, runOptions{
		ctx:                    canceledCtx,
		disableGlobalProviders: true,
		spanProcessor:          runRecorder,
	}); err == nil {
		t.Fatal("runWithOptions(canceled ctx) = nil, want error")
	}
	if len(runRecorder.Ended()) != 1 || runRecorder.Ended()[0].Name() != cloudflare.SpanCollect {
		t.Fatalf("runWithOptions(canceled ctx) ended spans = %d, want 1 collect span", len(runRecorder.Ended()))
	}
	if strings.Contains(runStderr.String(), "telemetry shutdown") {
		t.Fatalf("runWithOptions(canceled ctx) logged shutdown failure:\n%s", runStderr.String())
	}
}

func TestMetricsInitFailureLogsHealth(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	var stdout, stderr bytes.Buffer
	err := runWithOptions([]string{"--input", fixture}, strings.NewReader(""), &stdout, &stderr, nil, runOptions{
		disableGlobalProviders: true,
		newMetrics: func(metric.MeterProvider) (cloudflare.MetricsRecorder, error) {
			return nil, errors.New("synthetic meter registration error")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "initialize cloudflare metrics") {
		t.Fatalf("runWithOptions(metrics init fail) err = %v, want initialize cloudflare metrics", err)
	}
	if !strings.Contains(stderr.String(), "collector health:") {
		t.Fatalf("stderr missing collector health line on metrics-init failure:\n%s", stderr.String())
	}
	h := stderrHealth(t, stderr.String())
	if failures, _ := h["consecutive_failures"].(float64); failures != 1 {
		t.Fatalf("health consecutive_failures = %v, want 1 (%+v)", h["consecutive_failures"], h)
	}
	if lastErr, _ := h["last_error"].(string); !strings.Contains(lastErr, "initialize cloudflare metrics") {
		t.Fatalf("health last_error = %q, want initialize cloudflare metrics", lastErr)
	}
}

func TestRetryable429SetsErrorStatusOnCollectSpan(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	recorder := tracetest.NewSpanRecorder()
	req := sdk.Request{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           demoClaim(),
		Config:          map[string]any{"account_id": "acct-429", "base_url": srv.URL},
	}
	var stdin, stdout, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatal(err)
	}
	liveEnv := func(k string) (string, bool) {
		switch k {
		case cloudflareAuthEnv:
			return "cf-tok", true
		case redactionKeyEnv:
			return "cf-key", true
		default:
			return "", false
		}
	}
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, liveEnv, runOptions{
		disableGlobalProviders: true,
		spanProcessor:          recorder,
	}); err != nil {
		t.Fatalf("runWithOptions(429) error = %v", err)
	}

	res := assertStrictPureJSONStdout(t, stdout.Bytes())
	if res.State != sdk.ResultRetryable {
		t.Fatalf("429 result state = %s, want retryable", res.State)
	}

	var sawCollectErr, sawAPIErr bool
	for _, sp := range recorder.Ended() {
		attrs := spanAttrMap(sp.Attributes())
		switch sp.Name() {
		case cloudflare.SpanCollect:
			if sp.Status().Code == codes.Error &&
				attrs["cloudflare.outcome"] == string(sdk.ResultRetryable) &&
				attrs["cloudflare.failure_class"] == "rate_limited" {
				sawCollectErr = true
			}
		case cloudflare.SpanAPI:
			if sp.Status().Code == codes.Error && attrs["http.response.status_code"] == "429" {
				sawAPIErr = true
			}
		}
	}
	if !sawCollectErr || !sawAPIErr {
		t.Fatalf("expected error status on collect (%v) and api (%v) spans for 429 retryable", sawCollectErr, sawAPIErr)
	}
}

func TestBootstrapFailureNeverEchoesOTLPEndpointOrCredentials(t *testing.T) {
	const rawEndpoint = "https://user:secret@otlp.internal:4317/%zz"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", rawEndpoint)

	fixture := filepath.Join("..", "..", "testdata", "complete.json")
	var stdout, stderr bytes.Buffer
	err := run([]string{"--input", fixture}, strings.NewReader(""), &stdout, &stderr, nil)
	if err == nil {
		t.Fatal("run with malformed OTLP endpoint = nil, want error")
	}
	if err.Error() != "bootstrap collector telemetry: invalid telemetry configuration" {
		t.Fatalf("err = %q, want bounded static bootstrap error", err.Error())
	}
	combined := err.Error() + "\n" + stderr.String()
	for _, secret := range []string{"user:secret", "secret", "otlp.internal", "4317", "%zz"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("bootstrap failure leaked %q in error/stderr:\n%s", secret, combined)
		}
	}
	if !strings.Contains(stderr.String(), "collector health:") {
		t.Fatalf("stderr missing collector health line: %s", stderr.String())
	}
}
