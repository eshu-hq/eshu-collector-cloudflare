# Eshu Cloudflare Collector Agent Rules

- This repo owns the standalone `collector-cloudflare` process-adapter satellite (`github.com/eshu-hq/eshu-collector-cloudflare`), collecting read-only Cloudflare edge and Zero Trust metadata via `--sdk-stdio` (`collector-sdk/v1alpha3` paged + `collector-sdk/v1alpha1` single-shot). See [README.md](README.md), [docs/deployment.md](docs/deployment.md), and [docs/reference/telemetry.md](docs/reference/telemetry.md).
- Contract pins: `github.com/eshu-hq/eshu-sdk/factschema/cloudflare/v1` (8 `cloudflare_*` fact kinds, typed `factschema.EncodeCloudflare*` payloads only — never hand-build untyped payload maps), `github.com/eshu-hq/eshu-sdk/collector`, `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapCollector`), and `github.com/eshu-hq/eshu-sdk/runtimecontract`. Keep the module standalone (`boundary_test.go` rejects core `eshu` imports, sibling collector imports, and `C`).
- Agent toolkit: pinned at `v0.2.0` in [.agent-kit-version](.agent-kit-version). Install locally with `<path-to-eshu-agent-kit>/install.sh --version pin --repo .` (kit paths are ignored in [.gitignore](.gitignore)).
- Verification: `GOTOOLCHAIN=go1.26.12 make ci` (`go vet`, `golangci-lint run`, `golangci-lint fmt --diff`, `go mod tidy -diff`, `<500`-line `.go` file cap, `go build`, `go test -count=1 ./...`, `go test -race -count=1 ./...`) and `GOTOOLCHAIN=go1.26.12 make pre-push` (adds `>=90%` coverage floor and `git diff --check`).
- Code rules:
  - Every `.go` file must stay strictly `< 500` lines, carry the two-line MIT SPDX header (`// SPDX-License-Identifier: MIT` / `// Copyright (c) 2025-2026 eshu-hq`), and be formatted with `gofumpt`.
  - Every package directory with non-test `.go` files must have at least one `*_test.go` file (`[untested-source-diff]`).
  - Keep statement test coverage `>= 90%`.
- Redaction and security boundaries:
  - Zero secrets, raw API tokens, raw WAF or edge rule expressions, raw modified HTTP header values, or raw Logpush log payloads in emitted facts, health logs, tests, or fixtures.
  - Fingerprint WAF/edge expressions (`expression_fingerprint`), `TXT`/secret-like DNS targets (`target_fingerprint` + `target_redacted: true`, omitting raw `target`), and Logpush destination URLs (`destination_fingerprint`, credentials and query params stripped) via keyed HMAC-SHA256 (`redact/`). Strip userinfo/query from Zero Trust tunnel `origin_services`.
  - Read `CLOUDFLARE_API_TOKEN` and `ESHU_CLOUDFLARE_REDACTION_KEY` only from process environment variables at the command boundary — never from `request.Config`, CLI flags, or logs.
- Writing: write for capable colleagues; follow `docs/eshu/writing-for-agents.md` in `eshu-agent-kit` at `v0.2.0` and keep this file pointers-only.
