# eshu-collector-cloudflare

`eshu-collector-cloudflare` maps a Cloudflare account for Eshu: zones, DNS, WAF and edge rules, Zero Trust tunnels and Access apps, and Logpush jobs. It is a standalone, read-only collector that runs as an out-of-process `componentType: collector` extension, reads account and zone configuration from the Cloudflare REST API v4 (or an offline fixture JSON file for local runs), and never writes back to Cloudflare. Sensitive expressions and credentials are stripped before serialization, and the Eshu host receives the result as typed `eshu-sdk/factschema/cloudflare/v1` facts over `collector-sdk/v1alpha3` (with `collector-sdk/v1alpha1` single-shot compatibility).

## How collection flows

```mermaid
flowchart LR
  CF["Cloudflare REST API v4 or Fixture JSON"] --> Source["cloudflare.Client / FixtureProvider"]
  Source --> Redact["redact (HMAC-SHA256 + URL/DNS sanitization)"]
  Redact --> Gen["cloudflare.Generation (8 typed cloudflare_* kinds)"]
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

All 8 kinds are declared in [manifest.yaml](manifest.yaml) with schema version `1.0.0`, `sourceConfidence: [reported]`, and telemetry prefix `eshu_dp_cloudflare_`.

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

## Run locally

Build or run the fixture smoke path without Cloudflare credentials:

```bash
go run ./cmd/collector --input testdata/complete.json
```

Stamp the binary and manifest into a shared extension directory (container seed mode):

```bash
go run ./cmd/collector seed --dest /tmp/collector-seed --image-ref ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:0000000000000000000000000000000000000000000000000000000000000000
```

Run in SDK host stdio mode (the Eshu host supplies one JSON request on `stdin` matching `collector-sdk/v1alpha3` or `collector-sdk/v1alpha1`; its inner `config` object follows [config.example.json](config.example.json)):

```bash
go run ./cmd/collector --sdk-stdio < request.json
```

Each run writes the SDK result JSON to `stdout` and emits bounded, secret-free operational output on `stderr`:

- Per-claim structured JSON logs (`"msg":"cloudflare claim collected"`, with bounded `outcome`, `failure_class`, `fact_count`, `warning_count`, and `duration_ms`)
- `collector health: {...}` containing health state and effective resource bounds
- `collector metrics: {...}` containing flushed OpenTelemetry `eshu_dp_cloudflare_*` instrument snapshots (counts, sums, and bounded attributes)

## Configuration and deployment

Start from [config.example.json](config.example.json): it shows the SDK `config` object with sanitized placeholders and no secrets. Copy it into your activation or SDK request, replace the account and zone IDs, and pass credentials only through the environment.

| Variable | Required | Purpose |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | Live mode | Read-only Bearer token for the Cloudflare REST API v4. |
| `ESHU_CLOUDFLARE_REDACTION_KEY` | Live mode | Non-blank HMAC-SHA256 key for expression and target fingerprints. |
| `COLLECTOR_IMAGE_REF` | No | Digest-pinned image reference used by `collector seed` when `--image-ref` is not passed. |

See [docs/deployment.md](docs/deployment.md) for the full reference, including:

- The least-privilege Cloudflare API token permission matrix and graceful `403`/`404` degradation behavior
- Redaction and share-safety guarantees
- Complete Helm `componentExtensionCollector` deployment configuration for Eshu

For the collector protocol and authoring contract, see Eshu's [collector authoring guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [community extension authoring guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md).

## Development verification

This repository pins `go 1.26.11`. On hosts with a newer default Go toolchain, pass `GOTOOLCHAIN=go1.26.11` so `golangci-lint` matches the module toolchain:

```bash
GOTOOLCHAIN=go1.26.11 make ci
GOTOOLCHAIN=go1.26.11 make pre-push
```

Contributor setup and repository conventions live in [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
