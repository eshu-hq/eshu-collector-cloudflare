#!/usr/bin/env bash
# Resolves the immutable digest for this collector image after push and prints
# the manifest artifact line to pin. Usage: pin-digest.sh <repo:tag>.
set -euo pipefail
ref="${1:?usage: pin-digest.sh <repo:tag>}"
if [[ -z "${ref//[[:space:]]/}" || "$ref" == -* || "$ref" =~ [[:space:]] ]]; then
  echo "error: invalid image ref: ${ref}" >&2
  exit 1
fi
digest="$(docker inspect --format='{{index .RepoDigests 0}}' "$ref")"
if [[ ! "$digest" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "error: resolved digest is not sha256-pinned: ${digest}" >&2
  exit 1
fi
echo "Pin this in manifest.yaml artifacts:"
echo "  image: ${digest}"
