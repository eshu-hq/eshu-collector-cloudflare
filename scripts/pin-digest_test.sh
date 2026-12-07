#!/usr/bin/env bash
# Unit tests for scripts/pin-digest.sh using a stubbed docker binary.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="${repo_root}/scripts/pin-digest.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

stub_bin="${tmpdir}/bin"
mkdir -p "$stub_bin"

cat >"${stub_bin}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" != "inspect" ]]; then
  echo "unexpected docker subcommand: ${1:-}" >&2
  exit 2
fi
shift
if [[ "${1:-}" != "--format={{index .RepoDigests 0}}" ]]; then
  echo "unexpected format flag: ${1:-}" >&2
  exit 2
fi
shift
ref="${1:-}"
case "$ref" in
  ghcr.io/eshu-hq/eshu-collector-cloudflare:0.1.0)
    echo "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ;;
  ghcr.io/eshu-hq/eshu-collector-cloudflare:unpinned)
    echo "ghcr.io/eshu-hq/eshu-collector-cloudflare:unpinned"
    ;;
  *)
    echo "Error: No such object: ${ref}" >&2
    exit 1
    ;;
esac
EOF
chmod +x "${stub_bin}/docker"

export PATH="${stub_bin}:${PATH}"

# 1. Valid ref prints pinned manifest artifact line.
out="$(bash "$script" "ghcr.io/eshu-hq/eshu-collector-cloudflare:0.1.0")"
want=$'Pin this in manifest.yaml artifacts:\n  image: ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
if [[ "$out" != "$want" ]]; then
  echo "FAIL valid ref output mismatch:" >&2
  echo "got:  ${out}" >&2
  echo "want: ${want}" >&2
  exit 1
fi

# 2. Missing ref fails with usage.
if out="$(bash "$script" 2>&1)"; then
  echo "FAIL missing ref unexpectedly succeeded: ${out}" >&2
  exit 1
fi

# 3. Invalid refs (flag injection, whitespace, unknown image, unpinned digest) fail closed.
for bad_ref in "" "   " "--help" "bad ref" "ghcr.io/eshu-hq/does-not-exist:0.1.0" "ghcr.io/eshu-hq/eshu-collector-cloudflare:unpinned"; do
  if out="$(bash "$script" "$bad_ref" 2>&1)"; then
    echo "FAIL invalid ref '${bad_ref}' unexpectedly succeeded: ${out}" >&2
    exit 1
  fi
done

echo "PASS scripts/pin-digest_test.sh"
