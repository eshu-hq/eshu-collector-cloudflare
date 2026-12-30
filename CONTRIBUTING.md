# Contributing

## CI lanes

Every pull request runs `.github/workflows/ci.yml`, a thin caller over the
org reusable (`eshu-hq/.github` `go-collector-ci.yml` v3, pinned by peeled
commit SHA). A `changes` job selects lanes by path; `ci-complete` is the only
required check and passes when every needed lane succeeds and the rest were
legitimately skipped.

| PR changes | Lanes that run |
|---|---|
| Go sources, `go.mod`, `go.sum` | `lint`, `test`, `race` (+ coverage), `gosec` |
| `go.mod` / `go.sum` / `.golangci.yml` | above plus `govulncheck` |
| `**/testdata/**`, `**/*.json` fixtures | `test` only |
| `**/*.sh` | `shell` only |
| `.github/workflows/**` | `actionlint` plus the Go lanes |
| Docs only (`*.md`, `LICENSE`, `CODEOWNERS`) | `docs-check` (default-on) |

The `image` lane builds the `Dockerfile` collector image on PRs that change
what it embeds (`Dockerfile`, `.dockerignore`, `cmd/**`, `manifest.yaml`,
`testdata/**`, `go.mod`, `go.sum`, or Go sources). `actionlint` runs only on
workflow changes.

Pushes to `main` run every lane. A weekly schedule runs the `govulncheck` and
`gosec` sweeps; findings open or update an issue.

## Local checks

`make ci` runs the `lint`, `test`, and `race` lane commands. The lint lane is
`go vet`, `golangci-lint run` with the committed `.golangci.yml` (org set:
`govet`, `staticcheck`, `ineffassign`, `unused`, `errcheck`; `gofumpt`
formatting — golangci-lint v2 folds `gosimple`'s S-checks into `staticcheck`),
`go mod tidy -diff` drift, and the `< 500`-line cap on `.go` files.
`make pre-push` runs `make ci`, `git diff --check`, and enforces the
`COVERAGE_FLOOR=90` percent statement-coverage minimum.
