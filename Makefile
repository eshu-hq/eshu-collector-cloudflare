# Local CI parity: `make ci` runs the lint, test, and race lane commands.
GO ?= go
GOLANGCI_LINT_VERSION ?= v2.12.2
COVERAGE_FLOOR ?= 90

.PHONY: ci pre-push lint test race coverage

ci: lint test race

pre-push: ci coverage
	git diff --check

lint:
	$(GO) vet ./...
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...
	@diff_out="$$($(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) fmt --diff ./... || true)"; \
	if [ -n "$$diff_out" ]; then printf '%s\n' "$$diff_out"; exit 1; fi
	$(GO) mod tidy -diff
	@fail=0; \
	for f in $$(git ls-files --cached --others --exclude-standard '*.go'); do \
		[ -f "$$f" ] || continue; \
		lines=$$(wc -l < "$$f"); \
		if [ "$$lines" -ge 500 ]; then echo "$$f reaches or exceeds the <500-line cap ($$lines lines)"; fail=1; fi; \
	done; \
	exit $$fail

test:
	$(GO) build ./...
	$(GO) test ./... -count=1

race:
	$(GO) test ./... -race -count=1

coverage:
	$(GO) test -race -count=1 -covermode=atomic -coverprofile=/tmp/eshu-collector-cloudflare-cov.out ./...
	@total=$$($(GO) tool cover -func=/tmp/eshu-collector-cloudflare-cov.out | awk '/^total:/ { gsub(/%/, "", $$3); print $$3 }'); \
	rm -f /tmp/eshu-collector-cloudflare-cov.out; \
	echo "total coverage: $${total}% (floor $(COVERAGE_FLOOR)%)"; \
	awk -v total="$$total" -v floor="$(COVERAGE_FLOOR)" 'BEGIN { if (total + 0 < floor + 0) { printf "coverage %.1f%% is below floor %s%%\n", total, floor; exit 1 } }'
