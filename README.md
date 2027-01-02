# eshu-collector-cloudflare

`eshu-collector-cloudflare` collects read-only configuration from Cloudflare accounts and zones for Eshu. It reads zones, DNS records, WAF rulesets, edge rules, Zero Trust tunnels, Access applications, and Logpush job metadata from either the Cloudflare REST API v4 or an offline JSON fixture, strips sensitive expressions and credentials before serialization, and emits typed facts into Eshu's graph pipeline.

The collector runs out of process as an Eshu collector extension (`componentType: collector`) speaking `collector-sdk/v1alpha3` paged stdio (with `collector-sdk/v1alpha1` single-shot compatibility), emitting the 8 `cloudflare_*` fact kinds defined in `eshu-sdk/factschema/cloudflare/v1` alongside additive canonical `cloud.resource`, `cloud.dns_record`, and `cloud.warning` facts defined in `eshu-sdk/factschema/cloud/v1`. See [config.example.json](config.example.json) for a live SDK request configuration, [docs/deployment.md](docs/deployment.md) for Cloudflare API token permissions and Helm wiring, [docs/reference/telemetry.md](docs/reference/telemetry.md) for OpenTelemetry metrics, spans, W3C trace propagation, and canonical `stderr` JSON logs, the [Eshu collector authoring guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md), and the [Eshu SDK wiring guide](https://github.com/eshu-hq/eshu-sdk/blob/main/docs/guides/wire-up-a-collector.md).

## How collection flows

```mermaid
flowchart LR
  CF["Cloudflare REST API v4 or Fixture JSON"] --> Source["cloudflare.Client / FixtureProvider"]
  Source --> Redact["redact (HMAC-SHA256 + URL/DNS sanitization)"]
  Redact --> Gen["cloudflare.Generation (8 cloudflare_* + 3 canonical cloud.* kinds)"]
  Gen --> Stdio["collector --sdk-stdio (v1alpha3 paged / v1alpha1)"]
  Stdio --> Host["Eshu extensionhost"]
```

## When to use and when not to use

| Question | Answer |
|---|---|
| Use this collector when | You want Eshu to map Cloudflare accounts, zones, DNS routes, WAF posture, origin/transform/page rules, Zero Trust Tunnels, Access applications, and Logpush pipeline metadata. |
| Do not use this collector for | Capturing live HTTP traffic, raw WAF/Firewall event logs, DNS query analytics, Workers source code, or credential values. |
| Cross-provider origin correlation | Preserves canonical hostnames and IPs on non-secret `A`, `AAAA`, `CNAME`, `NS`, `MX`, `PTR`, `SRV`, and `ALIAS` DNS records (`NormalizedTarget`) plus sanitized tunnel origins (`http://host:port`) so downstream Eshu reducers can correlate proxied edges to AWS, GCP, or origin targets. |

## Emitted fact kinds

All 11 kinds (8 `cloudflare_*` kinds + 3 additive canonical `cloud.*` kinds) are declared in [manifest.yaml](manifest.yaml) with schema version `1.0.0`, `sourceConfidence: [reported]`, and telemetry prefix `eshu_dp_cloudflare_`.

| Kind | Scope | Summary |
|---|---|---|
| `cloudflare_zone` | Zone | Zone status, plan, nameservers, TLS mode, minimum TLS version, Always Use HTTPS. |
| `cloudflare_dns_record` | Zone | DNS routing and proxy posture; preserves canonical non-secret host targets and redacts `TXT`/`SPF`/secret-like values. |
| `cloudflare_waf_ruleset` | Zone | Managed WAF, custom WAF, and rate-limit rulesets with action counts and expression fingerprints. |
| `cloudflare_edge_rule` | Zone | Origin rules, transform rules (modified header names only), and legacy page rules with expression fingerprints. |
| `cloudflare_zero_trust_tunnel` | Account | `cloudflared` tunnel status, connector count/versions, ingress hostnames, and credential-stripped origin service endpoints. |
| `cloudflare_access_app` | Account | Zero Trust Access applications, domains, session duration, policy/IdP counts, and service-auth posture. |
| `cloudflare_logpush_job` | Account / Zone | Logpush dataset metadata, schedule, status timestamps, and sanitized destination scheme/host/bucket/prefix. |
| `cloudflare_collection_warning` | Account / Zone | Structured partial-degradation warnings when a scoped endpoint returns HTTP `403`/`404` or pagination caps trigger. |
| `cloud.resource` | Account / Zone | Additive canonical provider-neutral cloud resource mirror (`provider: "cloudflare"`) for zones, WAF rulesets, Zero Trust tunnels, Access apps, and Logpush jobs. |
| `cloud.dns_record` | Zone | Additive canonical provider-neutral DNS record mirror (`provider: "cloudflare"`) preserving the same redaction and fingerprinting guarantees as `cloudflare_dns_record`. |
| `cloud.warning` | Account / Zone | Additive canonical provider-neutral collection warning mirror (`provider: "cloudflare"`) paired with `cloudflare_collection_warning`. |

## Run locally

Run the offline fixture smoke path without Cloudflare credentials:

```bash
go run ./cmd/collector --input testdata/complete.json
```

Run in SDK host stdio mode against the checked-in fixture request ([examples/quickstart-request.json](examples/quickstart-request.json), `collector-sdk/v1alpha3` paged output, no credentials required):

```bash
go run ./cmd/collector --sdk-stdio < examples/quickstart-request.json
```

To run against the live Cloudflare REST API v4, copy [config.example.json](config.example.json), fill in your account and zone IDs, and pass credentials via environment variables:

```bash
CLOUDFLARE_API_TOKEN="<token>" ESHU_CLOUDFLARE_REDACTION_KEY="<redaction-key>" \
  go run ./cmd/collector --sdk-stdio < config.example.json
```

Stamp the binary and manifest into a shared extension directory (container seed mode):

```bash
go run ./cmd/collector seed --dest /tmp/collector-seed --image-ref ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:0000000000000000000000000000000000000000000000000000000000000000
```

Each run writes pure `collector.Result` JSON to `stdout` (including `telemetry` deltas for the `eshu_dp_cloudflare_*` instruments recorded during the run) and emits bounded, secret-free operational output on `stderr`:

- Canonical `telemetrycontract` JSON logs (`"message":"cloudflare claim collected"`, carrying `service_name`, `service_namespace`, `component`, `runtime_role`, `trace_id`, `span_id`, `severity_number`, and bounded `outcome`, `failure_class`, `fact_count`, `warning_count`, and `duration_ms`)
- `collector health: {...}` containing health state and effective resource bounds

See [docs/reference/telemetry.md](docs/reference/telemetry.md) for full details on `BootstrapCollector`, W3C trace propagation, spans, and OTLP environment variables.

## CLI flags and subcommands

| Flag / subcommand | Default | Purpose |
|---|---|---|
| `--input` | `testdata/complete.json` | Cloudflare fixture JSON input file used when `--sdk-stdio` is not set. |
| `--source-uri` | `https://example.invalid/source/cloudflare` | Credential-free source URI stamped on fixture-mode facts. |
| `--previous-digest` | `""` | Previous report digest for unchanged-generation detection in fixture mode. |
| `--max-records` | `0` (default bound) | Maximum records collected per claim (`0` selects the collector default). |
| `--max-payload-bytes` | `0` (default bound) | Maximum serialized payload bytes per fact (`0` selects the collector default). |
| `--claim-timeout-seconds` | `0` (default bound) | Claim wall-time limit in seconds (`0` selects the collector default). |
| `--max-page-bytes` | `0` (default bound) | Maximum result page bytes on `collector-sdk/v1alpha3` output (`0` selects the collector default). |
| `--sdk-stdio` | `false` | Read one collector SDK host request from `stdin` instead of running in local `--input` fixture mode. |
| `seed --dest <dir> [--image-ref <ref>]` | — | Subcommand that copies the `collector` binary and stamps `manifest.yaml` into `--dest` (uses `COLLECTOR_IMAGE_REF` when `--image-ref` is omitted). |

## Environment variables

Credentials and redaction secrets are read exclusively from process environment variables. Secret-like keys inside the SDK JSON `config` object (`api_token`, `token`, `api_key`, `secret`, `password`, `redaction_key`) are rejected.

| Variable | Required in live mode | Required in fixture mode | Purpose |
|---|---|---|---|
| `CLOUDFLARE_API_TOKEN` | Yes | No | Read-only Bearer token sent to Cloudflare REST API v4 (`https://api.cloudflare.com/client/v4`). Empty/missing or HTTP `401` produces a terminal `auth_denied` SDK failure result. |
| `ESHU_CLOUDFLARE_REDACTION_KEY` | Yes | No | Deployment-scoped non-blank secret used as the HMAC-SHA256 key for expression, redacted DNS target, and Logpush destination fingerprints. |
| `COLLECTOR_IMAGE_REF` | No | No | Optional digest-pinned `name@sha256:<64 hex>` stamped into seeded `manifest.yaml` when running `collector seed` without `--image-ref`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | No | OTLP collector endpoint (`host:port`, `http://...`, or `https://...`) for bounded trace export. Unset disables OTLP export. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | No | No | OTLP transport protocol (`grpc` default, or `http/protobuf`). |
| `OTEL_EXPORTER_OTLP_INSECURE` | No | No | Set `true` to disable TLS for bare `host:port` OTLP endpoints (`http://` endpoints infer insecure automatically). |
| `TRACEPARENT` | No | No | Fallback W3C `traceparent` header when `request.trace_context` is omitted. |
| `TRACESTATE` | No | No | Optional fallback W3C `tracestate` header paired with `TRACEPARENT`. |

## Configuration and deployment

See [config.example.json](config.example.json) for a full live `--sdk-stdio` request payload and [docs/deployment.md](docs/deployment.md) for:

- Least-privilege Cloudflare API token permission matrix and graceful `403`/`404` degradation behavior
- Redaction and share-safety guarantees
- SDK request `config` schema and page/record bounds
- Complete Helm `componentExtensionCollector` deployment configuration for Eshu

## Development verification

This repository pins `go 1.26.12`. On hosts with a newer default Go toolchain, pass `GOTOOLCHAIN=go1.26.12` so `golangci-lint` matches the module toolchain:

```bash
GOTOOLCHAIN=go1.26.12 make ci
GOTOOLCHAIN=go1.26.12 make pre-push
go test -v -count=1 -run TestProducerFixtureConformance ./...
```

Contributor setup and repository conventions live in [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Security

Report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new). See the organization security policy in [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
