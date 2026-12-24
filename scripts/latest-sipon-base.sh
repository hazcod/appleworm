#!/usr/bin/env bash
# SSOT: the latest-beta SIP-on Tart base to pass to verify-vm (beta = max-payout validation target).
# Prints the highest macOS-version SIP-on base from the live `tart list`; falls back to the known base
# if tart list is empty/unavailable so callers never get an empty value. Used by
# scripts/appleworm-mlx-only.sh (exports APPLEWORM_SIPON_BASE) and runner/hunt-mlx.mjs (reads that env,
# with the same literal as its own direct-invocation fallback). Always exits 0.
set -uo pipefail
FALLBACK="macos-27.4-26d5036l-sipon"
b="$(tart list 2>/dev/null | awk '$2 ~ /sipon/ {print $2}' | sort -V | tail -1)"
if [ -n "${b:-}" ]; then printf '%s\n' "$b"; else printf '%s\n' "$FALLBACK"; fi
exit 0
