# Telemetry reference

`eshu-collector-cloudflare` bootstraps OpenTelemetry metrics, traces, and canonical JSON logs per invocation using `BootstrapCollector` from `github.com/eshu-hq/eshu-sdk/otel`.

## Architecture

Each `--sdk-stdio` or `--input` invocation is short-lived and writes strictly pure JSON (`collector.Result` or `PagedResult`) to `stdout`. Operational telemetry flows along three separate channels:

```mermaid
flowchart LR
  Req["SDK Request (trace_context / TRACEPARENT)"] --> Boot["sdkotel.BootstrapCollector"]
  Boot --> Metrics["In-process ManualReader (5 eshu_dp_cloudflare_* metrics)"]
  Boot --> Traces["TracerProvider (cloudflare.collect + cloudflare.api spans)"]
  Boot --> Logs["telemetrycontract JSON Logger"]
  Metrics --> Stdout["stdout: Result.Telemetry delta"]
  Traces --> OTLP["Optional OTLP gRPC/HTTP export (500ms bounded flush)"]
  Logs --> Stderr["stderr: canonical JSON logs + collector health"]
```

- **Metrics** stay in-process on an OpenTelemetry `ManualReader` and serialize into `Result.Telemetry` on `stdout` for host-side cumulative replay. Metrics are never dumped to `stderr`.
- **Traces** inherit W3C Trace Context from the host request or environment, record `cloudflare.collect` and `cloudflare.api` spans, and flush to an optional OTLP endpoint within `DefaultCollectorShutdownTimeout` (`500ms`). Shutdown errors are logged and never fail the collector exit.
- **Logs** write canonical JSON lines via `telemetrycontract.NewLoggerWithWriter` to `stderr`, alongside one `collector health: {...}` summary line.

## Resource identity and manifest alignment

`manifest.yaml` declares `spec.telemetry.metricsPrefix: eshu_dp_cloudflare_`, which matches `collector.MetricsPrefix` in `manifest.go` and all five instruments registered by `cloudflare.NewOTELMetrics`.

| Field | Value |
|---|---|
| `service.name` | `eshu-collector-cloudflare` |
| `service.namespace` | `eshu` (`telemetrycontract.DefaultServiceNamespace`) |
| `service.version` | Collector version from `grant.Version` (locked to `manifest.yaml` `metadata.version`) |
| `component` | `dev.eshu.collector.cloudflare` (`collector.ComponentID`) |
| `runtime_role` | `collector` |
| Instrumentation scope | `github.com/eshu-hq/eshu-collector-cloudflare/cloudflare` |

## Metrics (`Result.Telemetry`)

All five metrics use strictly bounded enum attributes and pass `collector.Telemetry.Validate()` before serialization on `stdout`.

| Metric | Type | Unit | Labels | Description |
|---|---|---|---|---|
| `eshu_dp_cloudflare_claims_total` | `Int64Counter` | — | `outcome`, `failure_class` | Claims processed by outcome (`complete`, `partial`, `unchanged`, `retryable`, `terminal`) and bounded failure class (empty on non-failure). |
| `eshu_dp_cloudflare_facts_emitted_total` | `Int64Counter` | — | `fact_kind` | Facts emitted per `cloudflare_*` and canonical `cloud.*` fact kind. |
| `eshu_dp_cloudflare_warnings_total` | `Int64Counter` | — | `warning_kind`, `outcome` | Partial collection warnings (`permission_denied`, `unsupported`, `truncated`) and outcome (`permission_hidden`, `unsupported`, `truncated`). |
| `eshu_dp_cloudflare_redactions_total` | `Int64Counter` | — | — | Per-fact redaction markers recorded across legacy `cloudflare_*` and canonical `cloud.*` envelopes (each dual-emitted redacted observation increments once per emitted envelope). |
| `eshu_dp_cloudflare_claim_duration_seconds` | `Float64Histogram` | `s` | `outcome` | End-to-end claim collection duration in seconds with explicit seconds bucket boundaries (`0.01` through `300`). |

### Multi-page `collector-sdk/v1alpha3` accounting

On paged claims, `eshu_dp_cloudflare_facts_emitted_total` records each page's emitted slice so summing deltas across pages equals the reassembled fact count. Per-generation signals (`eshu_dp_cloudflare_claims_total`, `eshu_dp_cloudflare_warnings_total`, `eshu_dp_cloudflare_redactions_total`, and `eshu_dp_cloudflare_claim_duration_seconds`) record once on page 0.

## Spans

Spans are exported over OTLP only when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured; otherwise the tracer provider runs locally with zero network overhead while still supplying active `trace_id` and `span_id` values to canonical logs.

| Span | Kind | Bounded attributes | Error status |
|---|---|---|---|
| `cloudflare.collect` | Internal (root) | `cloudflare.mode` (`live` / `fixture`), `cloudflare.protocol`, `cloudflare.resumed_page`, `cloudflare.cache_hit`, `cloudflare.outcome`, `cloudflare.failure_class` (when non-empty), `cloudflare.fact_count`, `cloudflare.warning_count` | Set to `Error` with bounded failure class (or `cloudflare collection failed`) on terminal, retryable, or run error. |
| `cloudflare.api` | Client (child of `cloudflare.collect`) | `cloudflare.operation` (closed API operation enum such as `list_zones`, `list_dns_records`, `list_access_apps`), `http.request.method` (`GET`), `cloudflare.outcome` (`ok`, `degraded`, `error`), `cloudflare.warning_kind` (on `403`/`404` degradation), `http.response.status_code` (on degraded or HTTP error) | Set to `Error` (`cloudflare api request failed`) on non-degraded API failures (`401`, `429`, `5xx`, transport/decode errors). |

## W3C trace propagation

`BootstrapCollector` extracts W3C Trace Context in this order:

1. **`request.trace_context`** (`traceparent`, optional `tracestate`) on `collector-sdk/v1alpha3` `--sdk-stdio` requests. `trace_context` is validated with `TraceContext.Validate()` and rejected on `collector-sdk/v1alpha1` requests.
2. **`TRACEPARENT` / `TRACESTATE` environment variables** when `request.trace_context` is absent (including `collector-sdk/v1alpha1` stdio calls and `--input` fixture runs).

Outbound requests to `api.cloudflare.com` do not inject internal W3C trace headers so internal trace identifiers stay within Eshu's telemetry boundary.

## Canonical `stderr` JSON logs

Structured logs use `telemetrycontract.NewLoggerWithWriter` writing JSON objects to `stderr`. Each line carries:

- `timestamp` (RFC3339Nano UTC), `severity_text`, `message`
- `service_name`, `service_namespace`, `component`, `runtime_role`
- `trace_id`, `span_id`, `severity_number` (injected automatically by `telemetrycontract.TraceHandler` whenever a span is active on `ctx`)

Emitted operational messages:

| Message | Level | Fields |
|---|---|---|
| `cloudflare claim collected` | `INFO` | `outcome`, `failure_class`, `fact_count`, `warning_count`, `duration_ms` |
| `cloudflare provider request failed` | `WARN` | `operation`, `http_status`, `failure_class` |
| `cloudflare page cache operation failed` | `WARN` | `operation`, `reason` |
| `dropping collector telemetry to stay within stdout byte cap` | `WARN` | `reason`, `with_telemetry_bytes`, `without_telemetry_bytes`, `cap_bytes` |

One `collector health: {...}` line is also written to `stderr` at invocation end with liveness, digest/error state, and clamped resource bounds. `stdout` never receives logs, health lines, or raw metric dumps.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset (disabled) | OTLP collector endpoint (`host:port`, `http://...`, or `https://...`) for bounded trace export. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` | OTLP transport protocol: `grpc` or `http/protobuf`. |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | Set `true` to disable TLS for bare `host:port` OTLP endpoints (`http://` endpoints infer insecure automatically). |
| `TRACEPARENT` | unset | Fallback W3C `traceparent` header when `request.trace_context` is omitted. |
| `TRACESTATE` | unset | Optional fallback W3C `tracestate` header paired with `TRACEPARENT`. |

Credential variables (`CLOUDFLARE_API_TOKEN`, `ESHU_CLOUDFLARE_REDACTION_KEY`) are documented in [deployment.md](../deployment.md) and are never read by telemetry code.

## Redaction and share-safety guarantees

- **No secrets or credentials:** API tokens, redaction keys, authorization headers, and raw Cloudflare URLs are excluded from metrics, spans, and logs.
- **No high-cardinality identifiers:** Account IDs, zone IDs, zone names, rule expressions, and DNS targets are never placed in metric labels or span attributes.
- **Fail-closed validation:** `rt.CollectTelemetry` calls `collector.Telemetry.Validate()`, rejecting sensitive label keys, secret-like label values, non-finite numbers, duplicate series, and series/label/bucket counts above SDK caps.
