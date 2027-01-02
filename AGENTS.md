# Eshu Cloudflare Collector Agent Rules

- This repo owns the standalone `dev.eshu.collector.cloudflare` process-adapter satellite (`github.com/eshu-hq/eshu-collector-cloudflare`), collecting read-only Cloudflare edge and Zero Trust metadata via `--sdk-stdio` (`collector-sdk/v1alpha3` paged + `collector-sdk/v1alpha1` single-shot). See [README.md](README.md), [docs/deployment.md](docs/deployment.md), and [docs/reference/telemetry.md](docs/reference/telemetry.md).
- Contract pins: `github.com/eshu-hq/eshu-sdk/factschema/cloudflare/v1` (8 `cloudflare_*` fact kinds, typed `factschema.EncodeCloudflare*` payloads only) and `github.com/eshu-hq/eshu-sdk/factschema/cloud/v1` (3 additive canonical `cloud.*` fact kinds: `cloud.resource`, `cloud.dns_record`, `cloud.warning`, typed `factschema.EncodeCloud*` payloads only — never hand-build untyped payload maps), `github.com/eshu-hq/eshu-sdk/collector`, `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapCollector`), and `github.com/eshu-hq/eshu-sdk/runtimecontract`. Keep the module standalone (`boundary_test.go` rejects core `eshu` imports, sibling collector imports, and `C`).
- Verification: `GOTOOLCHAIN=go1.26.12 make ci` (`go vet`, `golangci-lint run`, `golangci-lint fmt --diff`, `go mod tidy -diff`, `<500`-line `.go` file cap, `go build`, `go test -count=1 ./...`, `go test -race -count=1 ./...`) and `GOTOOLCHAIN=go1.26.12 make pre-push` (adds `>=90%` coverage floor and `git diff --check`).
- Code rules:
  - Every `.go` file must stay strictly `< 500` lines, carry the two-line MIT SPDX header (`// SPDX-License-Identifier: MIT` / `// Copyright (c) 2025-2026 eshu-hq`), and be formatted with `gofumpt`.
  - Every package directory with non-test `.go` files must have at least one `*_test.go` file (`[untested-source-diff]`).
  - Keep statement test coverage `>= 90%`.
- Redaction and security boundaries:
  - Zero secrets, raw API tokens, raw WAF or edge rule expressions, raw modified HTTP header values, or raw Logpush log payloads in emitted facts, health logs, tests, or fixtures.
  - Fingerprint WAF/edge expressions (`expression_fingerprint`), `TXT`/secret-like DNS targets (`target_fingerprint` + `target_redacted: true`, omitting raw `target`), and Logpush destination URLs (`destination_fingerprint`, credentials and query params stripped) via keyed HMAC-SHA256 (`redact/`). Strip userinfo/query from Zero Trust tunnel `origin_services`.
  - Read `CLOUDFLARE_API_TOKEN` and `ESHU_CLOUDFLARE_REDACTION_KEY` only from process environment variables at the command boundary — never from `request.Config`, CLI flags, or logs.
- Writing: write for capable colleagues and keep this file pointers-only.

## Shared Dependencies & Anti-Duplication (eshu-sdk & eshu-parser)

- **Current shared modules in `go.mod`:** `github.com/eshu-hq/eshu-sdk/collector`, `github.com/eshu-hq/eshu-sdk/factschema`, `github.com/eshu-hq/eshu-sdk/otel`, `github.com/eshu-hq/eshu-sdk/runtimecontract`.
- **Pull as needed — never add unused deps, never reinvent:** only add a module to `go.mod` when this repository actually needs that capability, and consume the canonical module instead of writing local substitutes:
  - OpenTelemetry, Prometheus, W3C trace propagation, canonical stderr JSON logs (sanitized OTEL SDK errors): `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapService`, `BootstrapCollector`)
  - Collector stdio protocol, `cli`, `result`, paging, streaming, scope cursors, SSRF HTTP transport, URL/value redaction, conformance: `github.com/eshu-hq/eshu-sdk/collector` (and `eshu-sdk/collectorpack` for declarative HTTP packs)
  - Typed fact payloads, JSON Schemas, `StableID`, `docfacts`, fixtures: `github.com/eshu-hq/eshu-sdk/factschema`
  - Shared runtime/auth, truth, scope, query contracts, telemetry constants, `redact`, `exactdeadcode`: `github.com/eshu-hq/eshu-sdk/runtimecontract`
  - `{data, truth, error}` wire envelopes, `httpwire.EnvelopeMIME`, `resultshape`, `codegraph` DTOs: `github.com/eshu-hq/eshu-sdk/wirecontract` (never deprecated `eshu-sdk/apicontract`)
  - Pure-Go analysis engines (`cfg`, `taint`, `summary`, `valueflow`), fingerprints, TOML/manifest/Terraform classifiers & provider schemas: `github.com/eshu-hq/eshu-sdk/parsercontract`, `github.com/eshu-hq/eshu-sdk/terraformschema`
  - Full tree-sitter/HCL/IaC/Dockerfile/lockfile/SCIP parsing (requires CGO): `github.com/eshu-hq/eshu-parser`
  - Rule packs, extension registry index, alpha reducer plugins, `workflow.v1` protocol: `eshu-sdk/rulepack`, `eshu-sdk/registry`, `eshu-sdk/reducer`, `eshu-sdk/workflowv1`
- **Repo boundaries & enforcement:** Pure-Go (`CGO_ENABLED=0`) boundary: never import CGO `github.com/eshu-hq/eshu-parser`, `github.com/tree-sitter/*`, or `go-sitter-forest` directly; use pure-Go `eshu-sdk/parsercontract` / `eshu-sdk/terraformschema` when parser contracts or provider schemas are needed. Pulling any unlisted `eshu-sdk/*` module also requires updating this repo's existing import allowlist test where present; `github.com/eshu-hq/eshu-mcp/localmcp` is outside standalone collector/service boundaries. Enforced mechanically by `shared_deps_boundary_test.go` (non-test Go files only; stdlib AST check banning deprecated `eshu-sdk/apicontract`, direct `go.opentelemetry.io/otel/exporters/*` or `sdk{metric,trace}.New*Provider` setup outside `eshu-sdk/otel`, direct `tree-sitter` / `go-sitter-forest` imports, and CGO `github.com/eshu-hq/eshu-parser` imports).
