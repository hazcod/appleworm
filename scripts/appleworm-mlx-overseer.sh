#!/usr/bin/env bash
# APPLEWORM MLX-ONLY OVERSEER pass — runs on the runtime host, drives self-improvement via the LOCAL MLX server.
# NO commercial models: runner/overseer.mjs takes the gated MLX-primary branch (APPLEWORM_MLX_OVERSEER_ENABLED=1).
# One pass by default; set APPLEWORM_OVERSEER_INTERVAL_MS to loop. Installed at ~/appleworm/scripts/.
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:$PATH"
cd "$(cd "$(dirname "$0")/.." && pwd)"

_EP="$PWD/scripts/mlx-endpoint.env"; if [ -r "$_EP" ]; then . "$_EP"; fi   # endpoint SSOT (no drift)
URL="${APPLEWORM_MLX_URL:-http://127.0.0.1:8900/v1}"   # DeepSeek oMLX (GLM :8899 retired 2026-12-24); keep in step with scripts/appleworm-mlx-only.sh
MODELS_JSON="$(curl -sf -m 5 "$URL/models" 2>/dev/null || true)"
if [ -z "$MODELS_JSON" ]; then
  echo "[appleworm-mlx-overseer] MLX server not answering on $URL — down (peer-managed). Aborting." >&2
  exit 1
fi
MODEL="${AVHS_MLX_MODEL_OVERRIDE:-$(printf '%s' "$MODELS_JSON" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);process.stdout.write(String((j.data&&j.data[0]&&j.data[0].id)||""));}catch{}})')}"
if [ -z "$MODEL" ]; then echo "[appleworm-mlx-overseer] no served model id — aborting." >&2; exit 1; fi

# Deployed runtime reads APPLEWORM_* ; set both prefixes so either naming works.
# The runtime host has Tart victim bases (SIP-on base macos-27.4-26d5036l-sipon), but the overseer's
# IPSW-restore autostage can still download multi-GB IPSWs every cycle; default victim-infra OFF here;
# flip APPLEWORM_TART_*=1 once victim hosting is ready. Overridable, NOT a hard disable.
export APPLEWORM_TART_RESTORE_AUTOSTAGE="${APPLEWORM_TART_RESTORE_AUTOSTAGE:-0}"
export APPLEWORM_TART_BASE_REFRESH_AUTO="${APPLEWORM_TART_BASE_REFRESH_AUTO:-0}"
export APPLEWORM_TART_SMOKE_CONTENTION_AUTORECOVERY="${APPLEWORM_TART_SMOKE_CONTENTION_AUTORECOVERY:-0}"

for P in APPLEWORM AVHS; do
  export ${P}_LOCAL_LLM=1
  export ${P}_LOCAL_LLM_URL="$URL"
  export ${P}_LOCAL_LLM_MODEL="$MODEL"
  export ${P}_LOCAL_LLM_FAST_MODEL="$MODEL"
  export ${P}_LOCAL_LLM_QUALITY_MODEL="$MODEL"
  export ${P}_MLX_OVERSEER_ENABLED=1    # take the gated MLX-primary branch in overseerCycle
done
export APPLEWORM_MEM_BIN="$PWD/bin/appleworm-mem"
export AVHS_MEM_BIN="$PWD/bin/appleworm-mem"

echo "[appleworm-mlx-overseer] model=$MODEL — one MLX self-improvement pass (local, loopback-only)."
exec node runner/overseer.mjs
