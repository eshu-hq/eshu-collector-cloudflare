# Deploying eshu-collector-cloudflare

This guide covers Cloudflare API token scoping, redaction controls, SDK request configuration, and Helm wiring to run `collector-cloudflare` as an Eshu extension collector. For the underlying protocol, see Eshu's [collector authoring guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [community extension authoring guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md).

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

If your token omits optional permissions (for example Zero Trust Tunnel, Access, or Logpush) or a zone plan does not enable an endpoint, the collector does not abort the account claim on HTTP `403` or `404`. Instead, it marks the claim result `partial`, emits a `cloudflare_collection_warning` fact with the sanitized endpoint path and status code, and finishes emitting facts for every accessible endpoint.

Top-level authentication (`401`), rate limits (`429`), and server errors (`5xx`) still map to typed provider failures so Eshu retries transient errors and dead-letters invalid credentials.

## Redaction and share-safety guarantees

All sanitization runs in [redact/redact.go](../redact/redact.go) before facts enter `cloudflare.Generation`:

1. **WAF and edge rule expressions:** Raw rule expressions are passed through keyed HMAC-SHA256 (`ExpressionFingerprint`: `redacted:hmac-sha256:<hex>`) and never emitted.
2. **Transform rules:** `http_request_late_transform` rules extract only modified HTTP header names (`modified_header_names`); header values are dropped.
3. **DNS records:** `A`, `AAAA`, `CNAME`, `NS`, `MX`, `PTR`, `SRV`, and `ALIAS` records preserve canonical hostnames/IPs in `Target` and `NormalizedTarget` (parsing numeric priority/weight/port prefixes for `MX`/`SRV`, and redacting any malformed, query-bearing, or secret-like values) for cross-cloud origin correlation. `TXT`, `SPF`, and secret-like records omit `Target`/`NormalizedTarget`, set `TargetRedacted: true`, and emit only `TargetFingerprint`. Secret-like DNS comments are dropped.
4. **Tunnel origins:** `SanitizeOriginService` strips userinfo, paths, query strings, and fragments (for example `http://user:pass@origin.internal:8080/health?token=x` becomes `http://origin.internal:8080`).
5. **Logpush jobs:** Only metadata is collected; log payloads are never fetched. `SanitizeLogpushDestination` drops userinfo and query tokens while keeping sanitized `Scheme`, `Host`/`Bucket`, `PathPrefix`, and `DestinationFingerprint`.

## SDK request config fields (`--sdk-stdio`)

Copy [config.example.json](../config.example.json) as a starting point: it is the inner `config` object below with sanitized placeholder IDs and no secrets. Replace `account_id` (and `zone_ids`, unless you want every zone in the account) with your own values, and keep credentials in the environment variables above — never in this object.

Live mode is used when `config.source.input` is unset:

- `config.account_id` (string): Cloudflare account ID; optional if `claim.scope.id` uses `cloudflare:account:<account_id>`.
- `config.account_name` (string, optional): Override display name for the account.
- `config.zone_ids` (`[]string`, optional): Restrict collection to listed Cloudflare zone IDs.
- `config.base_url` (string, optional): Override Cloudflare API base URL (defaults to `https://api.cloudflare.com/client/v4`).
- `config.api_token_env` (string, optional): Environment variable holding the API token; if set, it must be `CLOUDFLARE_API_TOKEN`.
- `config.source.redactionKeyEnv` (string, optional): Environment variable holding the redaction key; if set, it must be `ESHU_CLOUDFLARE_REDACTION_KEY`.
- `config.source.input` (string, fixture mode only): Path to an offline fixture JSON file. Setting it selects fixture mode instead of live collection.
- `config.source.sourceURI` (string, optional): Credential-free source URI recorded for the collection; defaults to `config.base_url` in live mode.
- `config.freshness.previousDigest` (string, optional): Prior content digest for unchanged detection.
- `config.limits` (object, optional): Positive integer overrides for `maxRecordsPerClaim` (default `5000`), `maxPayloadBytes` (default `32768`), `claimTimeoutSeconds` (default `300`), and `maxPageBytes` (capped at `4128768` bytes, i.e., `4 MiB - 64 KiB` envelope headroom). The Eshu extension host caps one v1alpha3 claim at `DefaultMaxResultPages = 64` pages; `PaginateResult` fails closed with terminal `page-budget-exceeded` before emitting page 0 if the split exceeds 64 pages.

## Operator telemetry on `stderr`

The collector binary constructs an in-process OpenTelemetry SDK meter provider per invocation and writes bounded, secret-free operational telemetry to `stderr` on both success and failure exits:

- **Per-claim structured JSON logs:** `slog` JSON entries (`"msg":"cloudflare claim collected"`) recorded on every claim return path (complete, partial, unchanged, retryable, and terminal failures) with bounded `outcome`, `failure_class`, `fact_count`, `warning_count`, and `duration_ms`, plus secret-free warning logs (`"msg":"cloudflare provider request failed"`) carrying sanitized `operation`, `http_status`, and `failure_class` on provider HTTP failures.
- **`collector health: {...}`:** JSON snapshot of collector health (`alive`, `last_digest`, `last_error`, `consecutive_failures`) and the effective clamped `resource` limits (including `max_page_bytes`, capped at `4128768`).
- **`collector metrics: {...}`:** Compact JSON snapshot flushed from the OpenTelemetry SDK reader before process exit containing recorded `eshu_dp_cloudflare_*` instruments (`eshu_dp_cloudflare_claims_total`, `eshu_dp_cloudflare_facts_emitted_total`, `eshu_dp_cloudflare_warnings_total`, `eshu_dp_cloudflare_redactions_total`, and `eshu_dp_cloudflare_claim_duration_seconds`) with bounded enum attributes only. On multi-page v1alpha3 claims, `facts_emitted_total` records each page's emitted slice (summing across all pages to the reassembled fact count) while per-generation counters (`claims_total`, `warnings_total`, `redactions_total`) record once on page 0.

## Helm configuration (`componentExtensionCollector`)

Wire `collector-cloudflare` into Eshu's Helm chart alongside the Cloudflare secrets in a Kubernetes `Secret`:

```yaml
componentExtensionCollector:
  enabled: true
  trustMode: allowlist
  allowIds:
    - collector-cloudflare
  allowPublishers:
    - eshu-hq
  extensionEgressPolicyJSON: |
    {
      "rules": [
        {
          "componentId": "collector-cloudflare",
          "allowedHosts": ["api.cloudflare.com"]
        }
      ]
    }
  activations:
    - instanceId: cloudflare-prod
      componentId: collector-cloudflare
      componentVersion: "0.1.0"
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
