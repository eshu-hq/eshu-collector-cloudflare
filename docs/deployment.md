# Deploying eshu-collector-cloudflare

This guide covers Cloudflare API token scoping, redaction controls, SDK request configuration, and Helm wiring to run `dev.eshu.collector.cloudflare` as an Eshu extension collector.

## Environment variables

Credentials and redaction secrets are read exclusively from the process environment. Passing secret-like keys (`api_token`, `token`, `api_key`, `secret`, `password`, `redaction_key`) inside the SDK JSON `config` object is rejected.

| Variable | Required in live mode | Required in fixture mode | Purpose |
|---|---|---|---|
| `CLOUDFLARE_API_TOKEN` | Yes | No | Read-only Bearer token sent to Cloudflare REST API v4 (`https://api.cloudflare.com/client/v4`). Empty/missing or HTTP `401` produces a terminal `auth_denied` SDK failure result. |
| `ESHU_CLOUDFLARE_REDACTION_KEY` | Yes | No | Deployment-scoped non-blank secret used as the HMAC-SHA256 key for expression, redacted DNS target, and Logpush destination fingerprints. |
| `COLLECTOR_IMAGE_REF` | No | No | Optional digest-pinned `name@sha256:<64 hex>` stamped into seeded `manifest.yaml` when running `collector seed` without `--image-ref`. |

## Least-privilege Cloudflare API token permissions

Create a scoped Cloudflare API token using only Read permissions for one account (and either all zones in that account or specific zones listed in `config.zone_ids`).

| Token Scope | Permission | Access | API Endpoints Called |
|---|---|---|---|
| Zone | `Zone` | `Read` | `GET /zones?account.id=...` |
| Zone | `Zone Settings` | `Read` | `GET /zones/{id}/settings` (`ssl`, `min_tls_version`, `always_use_https`) |
| Zone | `DNS` | `Read` | `GET /zones/{id}/dns_records` |
| Zone | `Zone WAF` | `Read` | `GET /zones/{id}/rulesets`, `GET /zones/{id}/rulesets/{id}` (`http_request_firewall_managed`, `http_request_firewall_custom`, `http_ratelimit`) |
| Zone | `Origin Rules` | `Read` | `GET /zones/{id}/rulesets/{id}` (`http_request_origin`) |
| Zone | `Transform Rules` | `Read` | `GET /zones/{id}/rulesets/{id}` (`http_request_late_transform`) |
| Zone | `Page Rules` | `Read` | `GET /zones/{id}/pagerules` |
| Zone | `Logs` | `Read` | `GET /zones/{id}/logpush/jobs` |
| Account | `Account Settings` | `Read` | Account zone scoping and metadata |
| Account | `Cloudflare Tunnel` | `Read` | `GET /accounts/{id}/cfd_tunnel`, `GET /accounts/{id}/cfd_tunnel/{id}/configurations` |
| Account | `Access: Apps and Policies` | `Read` | `GET /accounts/{id}/access/apps` |
| Account | `Logs` | `Read` | `GET /accounts/{id}/logpush/jobs` |

### Partial degradation on HTTP 403 or 404

If your token omits optional permissions (for example Zero Trust Tunnel, Access, or Logpush) or a zone plan does not enable an endpoint, the collector does not abort the account claim on HTTP `403` or `404`. Instead, it marks the claim result `partial`, emits `cloudflare_collection_warning` and canonical `cloud.warning` facts with the sanitized endpoint path and status code, and finishes emitting facts for every accessible endpoint.

Top-level authentication (`401`), rate limits (`429`), and server errors (`5xx`) still map to typed provider failures so Eshu retries transient errors and dead-letters invalid credentials.

## Redaction and share-safety guarantees

All sanitization runs in [redact/redact.go](../redact/redact.go) before facts enter `cloudflare.Generation`:

1. **WAF and edge rule expressions:** Raw rule expressions are passed through keyed HMAC-SHA256 (`ExpressionFingerprint`: `redacted:hmac-sha256:<hex>`) and never emitted.
2. **Transform rules:** `http_request_late_transform` rules extract only modified HTTP header names (`modified_header_names`); header values are dropped.
3. **DNS records:** `A`, `AAAA`, `CNAME`, `NS`, `MX`, `PTR`, `SRV`, and `ALIAS` records preserve canonical hostnames/IPs in `Target` and `NormalizedTarget` (parsing numeric priority/weight/port prefixes for `MX`/`SRV`, and redacting any malformed, query-bearing, or secret-like values) for cross-cloud origin correlation. `TXT`, `SPF`, and secret-like records omit `Target`/`NormalizedTarget`, set `TargetRedacted: true`, and emit only `TargetFingerprint`. Secret-like DNS comments are dropped.
4. **Tunnel origins:** `SanitizeOriginService` strips userinfo, paths, query strings, and fragments (for example `http://user:pass@origin.internal:8080/health?token=x` becomes `http://origin.internal:8080`).
5. **Logpush jobs:** Only metadata is collected; log payloads are never fetched. `SanitizeLogpushDestination` drops userinfo and query tokens while keeping sanitized `Scheme`, `Host`/`Bucket`, `PathPrefix`, and `DestinationFingerprint`.

## SDK request config fields (`--sdk-stdio`)

See [config.example.json](../config.example.json) for a complete live request payload and [examples/quickstart-request.json](../examples/quickstart-request.json) for a fixture-backed request. Live mode is used when `config.source.input` is unset:

- `config.account_id` (string): Cloudflare account ID; optional if `claim.scope.id` uses `cloudflare:account:<account_id>`.
- `config.account_name` (string, optional): Override display name for the account.
- `config.zone_ids` (`[]string`, optional): Restrict collection to listed Cloudflare zone IDs.
- `config.base_url` (string, optional): Override Cloudflare API base URL (defaults to `https://api.cloudflare.com/client/v4`).
- `config.api_token_env` (string, optional): Environment variable name for the API token; if set, must be `"CLOUDFLARE_API_TOKEN"`.
- `config.source.redactionKeyEnv` (string, optional): Environment variable name for the HMAC-SHA256 redaction key; if set, must be `"ESHU_CLOUDFLARE_REDACTION_KEY"`.
- `config.freshness.previousDigest` (string, optional): Prior content digest for unchanged detection.
- `config.limits` (object, optional): Positive integer overrides for `maxRecordsPerClaim` (default `5000`, covering ~2,500 collected Cloudflare objects during additive dual-emission of `cloudflare_*` + `cloud.*` facts — raise `maxRecordsPerClaim` to `2x` object count on larger accounts), `maxPayloadBytes` (default `32768`), `claimTimeoutSeconds` (default `300`), and `maxPageBytes` (capped at `4128768` bytes, i.e., `4 MiB - 64 KiB` envelope headroom). The Eshu extension host caps one v1alpha3 claim at `DefaultMaxResultPages = 64` pages; `PaginateResult` fails closed with terminal `page-budget-exceeded` before emitting page 0 if the split exceeds 64 pages. Note: upgrading from an 8-kind release to the 11-kind dual-emission contract requires reissuing the collector grant with all 11 emitted kinds.

## Operator telemetry

The collector binary bootstraps telemetry per invocation via `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapCollector`). See [docs/reference/telemetry.md](reference/telemetry.md) for the complete instrument, span, log, and environment variable reference:

- **`Result.Telemetry` on `stdout`:** Recorded `eshu_dp_cloudflare_*` counters and histograms (`eshu_dp_cloudflare_claims_total`, `eshu_dp_cloudflare_facts_emitted_total`, `eshu_dp_cloudflare_warnings_total`, `eshu_dp_cloudflare_redactions_total`, and `eshu_dp_cloudflare_claim_duration_seconds`) relay inside the `collector.Result` JSON payload for host-side cumulative replay and are never dumped to `stderr`. On multi-page v1alpha3 claims, `facts_emitted_total` records each page's emitted slice (summing across all pages to the reassembled fact count) while per-generation counters (`claims_total`, `warnings_total`, `redactions_total`) record once on page 0.
- **Spans and W3C propagation:** Extracts W3C `traceparent`/`tracestate` from `request.trace_context` (with `TRACEPARENT`/`TRACESTATE` env fallback), records bounded `cloudflare.collect` and `cloudflare.api` spans, and flushes to `OTEL_EXPORTER_OTLP_ENDPOINT` (when set) within a non-fatal `500ms` shutdown timeout.
- **Canonical `stderr` JSON logs:** `telemetrycontract` JSON entries (`"message":"cloudflare claim collected"`, plus `"message":"cloudflare provider request failed"` on HTTP errors) carrying `trace_id`, `span_id`, `service_name`, `service_namespace`, `component`, `runtime_role`, and bounded outcome fields.
- **`collector health: {...}` on `stderr`:** JSON snapshot of collector health (`alive`, `last_digest`, `last_error`, `consecutive_failures`) and the effective clamped `resource` limits (including `max_page_bytes`, capped at `4128768`).

## Helm configuration (`componentExtensionCollector`)

Wire `dev.eshu.collector.cloudflare` into Eshu's Helm chart alongside the Cloudflare secrets in a Kubernetes `Secret`:

```yaml
componentExtensionCollector:
  enabled: true
  trustMode: allowlist
  allowIds:
    - dev.eshu.collector.cloudflare
  allowPublishers:
    - eshu-hq
  extensionEgressPolicyJSON: |
    {
      "rules": [
        {
          "componentId": "dev.eshu.collector.cloudflare",
          "allowedHosts": ["api.cloudflare.com"]
        }
      ]
    }
  activations:
    - instanceId: cloudflare-prod
      componentId: dev.eshu.collector.cloudflare
      componentVersion: "0.1.1"
      mode: seed-and-host
      seed:
        image: ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:<published-amd64-digest>
      host:
        sourceSystem: cloudflare
        scope: cloudflare:account:<cloudflare-account-id>
      process:
        args:
          - --sdk-stdio
      config:
        account_id: "<cloudflare-account-id>"
        account_name: "Production Edge"
        limits:
          maxRecordsPerClaim: 5000
          maxPayloadBytes: 32768
          claimTimeoutSeconds: 120
          maxPageBytes: 4128768
      grants:
        allowedFactKinds:
          - cloudflare_zone
          - cloudflare_dns_record
          - cloudflare_waf_ruleset
          - cloudflare_edge_rule
          - cloudflare_zero_trust_tunnel
          - cloudflare_access_app
          - cloudflare_logpush_job
          - cloudflare_collection_warning
          - cloud.resource
          - cloud.dns_record
          - cloud.warning
      extraEnv:
        - name: CLOUDFLARE_API_TOKEN
          valueFrom:
            secretKeyRef:
              name: cloudflare-collector-credentials
              key: CLOUDFLARE_API_TOKEN
        - name: ESHU_CLOUDFLARE_REDACTION_KEY
          valueFrom:
            secretKeyRef:
              name: cloudflare-collector-credentials
              key: ESHU_CLOUDFLARE_REDACTION_KEY
```

Replace `<published-amd64-digest>` with the published GHCR digest verified via `cosign` and `gh attestation verify` from the release workflow, and `<cloudflare-account-id>` with the target Cloudflare account ID.

## Upgrading from 0.1.0

`0.1.1` normalizes the component identity and raises the core compatibility floor for `eshu-registry` publication (`eshu-hq/eshu#13817`):

- **Component ID rename:** `collector-cloudflare` is now `dev.eshu.collector.cloudflare`. Update `componentExtensionCollector.allowIds`, `extensionEgressPolicyJSON` (`componentId`), and each activation's `componentId` and `componentVersion` (`"0.1.1"`).
- **Grant reissue:** `grant.Check` requires exact `producer_id` and `version` match, so reissue core producer grants for `dev.eshu.collector.cloudflare` at version `0.1.1` (see [grant/grant.go](../grant/grant.go)).
- **Core floor:** `spec.compatibleCore` is raised from `>=0.0.5 <0.2.0` to `>=0.1.1 <0.2.0`; Eshu core must be `>=0.1.1` before activating `0.1.1`.
- **Release digest pinning:** `manifest.yaml` is prepared on `main` before cutting the `v0.1.1` tag; after `.github/workflows/release.yml` publishes and signs `v0.1.1`, a follow-up PR pins the real GHCR `@sha256:<digest>` into `manifest.yaml` before registry publication.
