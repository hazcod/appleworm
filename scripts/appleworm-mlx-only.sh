#!/usr/bin/env bash
# APPLEWORM MLX-ONLY hunt wrapper — runs on the runtime host, points at the LOCAL MLX server.
# NO commercial models: invokes runner/hunt-mlx.mjs directly (spawns no Claude/Codex/K3 CLI).
# Installed at ~/appleworm/scripts/appleworm-mlx-only.sh on the runtime host.
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:$PATH"   # node/curl live in brew; ssh non-login PATH omits them
cd "$(cd "$(dirname "$0")/.." && pwd)"                      # repo root = ~/appleworm

_EP="$PWD/scripts/mlx-endpoint.env"; if [ -r "$_EP" ]; then . "$_EP"; fi   # endpoint SSOT (no drift)
URL="${APPLEWORM_MLX_URL:-http://127.0.0.1:8900/v1}"                             # loopback ONLY — never 0.0.0.0

# Preflight: the peer-managed MLX server must be answering. If it's down (intentionally, until
# the peer brings it up), abort cleanly — do NOT proceed and do NOT let the runner spawn its own.
MODELS_JSON="$(curl -sf -m 5 "$URL/models" 2>/dev/null || true)"
if [ -z "$MODELS_JSON" ]; then
  echo "[appleworm-mlx-only] MLX server not answering on $URL — it is down (peer-managed). Hunter stays stopped. Aborting." >&2
  exit 1
fi

# Derive the served model id from the live endpoint — do NOT hardcode: the engine/id may be
# mlx-vlm or llama.cpp GGUF, not the original mlx_lm id. Single source of truth = the server.
# Optional explicit override via AVHS_MLX_MODEL_OVERRIDE.
MODEL="${AVHS_MLX_MODEL_OVERRIDE:-$(printf '%s' "$MODELS_JSON" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);const id=(j.data&&j.data[0]&&j.data[0].id)||"";process.stdout.write(String(id));}catch{}})')}"
if [ -z "$MODEL" ]; then
  echo "[appleworm-mlx-only] could not read a served model id from $URL/models — aborting." >&2
  exit 1
fi

# The deployed runtime reads APPLEWORM_* ; set both prefixes so either naming works.
HOSTPORT="${URL#*://}"; HOSTPORT="${HOSTPORT%%/*}"; PORT="${HOSTPORT##*:}"
for P in APPLEWORM AVHS; do
  export ${P}_LOCAL_LLM=1
  export ${P}_LOCAL_LLM_URL="$URL"
  export ${P}_LOCAL_LLM_PORT="$PORT"
  export ${P}_LOCAL_LLM_MODEL="$MODEL"
  export ${P}_LOCAL_LLM_FAST_MODEL="$MODEL"
  export ${P}_LOCAL_LLM_QUALITY_MODEL="$MODEL"
  export ${P}_MLX_HUNT_ENABLED=1          # opt in to autonomous MLX hunt cycles
  export ${P}_MLX_HUNT_PROFILE=quality
done
export APPLEWORM_MEM_BIN="$PWD/bin/appleworm-mem"
export APPLEWORM_SIPON_BASE="$(bash "$PWD/scripts/latest-sipon-base.sh" 2>/dev/null || echo macos-27.4-26d5036l-sipon)"   # latest-beta SIP-on verify-vm base (SSOT)
export AVHS_MEM_BIN="$PWD/bin/appleworm-mem"
# TEST default = 1 cycle; set APPLEWORM_CYCLES=0 for continuous.
export APPLEWORM_CYCLES="${APPLEWORM_CYCLES:-${AVHS_CYCLES:-1}}"
export AVHS_CYCLES="$APPLEWORM_CYCLES"

echo "[appleworm-mlx-only] server up (loopback). served model=$MODEL cycles=$APPLEWORM_CYCLES — starting MLX-only hunt."
# stdin = extra steer appended to prompts/hunter-base-mlx.md.
# Default STEER tracks the adaptive controller (data/focus.json), so the MLX hunter covers the open
# backlog like claude/codex instead of a hardcoded surface. AVHS_MLX_STEER overrides (e.g. eval pins).
# SSOT: focus classes live only in data/focus.json; do not re-type a surface list here.
FOCUS="$(node -e 'const fs=require("fs");try{process.stdout.write(String(JSON.parse(fs.readFileSync("data/focus.json","utf8")).focus||""))}catch{}' 2>/dev/null || true)"
STEER="${AVHS_MLX_STEER:-${FOCUS:+Focus this cycle on the current adaptive frames: $FOCUS. }Focus on vulnerability chaining and exploit development: run 'chain conversions -compact -n 10' and pick the first plan WITHOUT blocked= and WITHOUT busy=true (a proven link that must move to a higher rung/capability, e.g. arbitrary-read -> pc-control/code-exec at kernel) and drive that conversion in a distinct victim. Kernel conversions with no blocked= are RUNNABLE via 'verify-vm -base ${APPLEWORM_SIPON_BASE}' (the beta base is present; the doctor Tart VM health FAIL is about host-exact bases, not the beta base) — do NOT pivot away from kernel plans unless verify-vm actually fails. ALWAYS pass '-base ${APPLEWORM_SIPON_BASE}' to verify-vm: the default host-exact base macos-27.3.1-26c91-sipon is missing. The wrapper already stages -poc into the guest at the same path; do NOT copy the poc onto itself in -build (use -build 'echo BUILD' or omit -build). Keep verify-vm guest runs inside the 300s Bash tool budget (verify-vm -timeout defaults to 150s; shorten the guest loop if boot+run would exceed it). If a kernel plan is blocked=escalation-stale-cooldown, clear it with 'observe -lead <key> -pre-target-blocked=false -evidence <artifact>' or claim it with 'lease -override-new-method' (new method/input), then run verify-vm -base ${APPLEWORM_SIPON_BASE}. If the top plans are busy=true or blocked=, pivot to the top userland plan with 'chain conversions -compact -n 10 -position uid501-unsandboxed' (or other-uid-daemon/root/app-sandbox). If every plan is busy=true or blocked=, widen to -n 20 and the remaining positions, then take the highest-EV conversion-pressure row from 'yield-plan next -n 10' (plain output; -compact is not a flag) that is not leased. Record typed -requires/-grants/-grant-rung/-grant-capability and pursue Target Flags. Do not mint new breadth until the conversion is resolved.}"
WORKERS="${AVHS_WORKERS:-1}"
case "$WORKERS" in ''|*[!0-9]*) WORKERS=1 ;; esac   # non-numeric -> safe default
if [ "$WORKERS" -le 1 ]; then
  # single-worker (default, unchanged): exec so launchd tracks the node process directly
  printf '%s\n' "$STEER" | exec node runner/hunt-mlx.mjs
fi

# Multistream: N independent hunt workers share the ONE continuous-batching MLX server
# (max-concurrent-requests=8), so N streams multiply aggregate leads/hour off a single
# weight-read. The lease (appleworm-mem, flock-atomic, owner-keyed by APPLEWORM_RUN_ID)
# stops two workers double-leading a lead; on a busy lease a worker takes the next plan.
MULTI_STEER="$STEER

CONCURRENT WORKERS ACTIVE: other MLX hunt workers run in parallel against the same lead queue. 'chain conversions' now annotates busy=true for leads already leased; pick the first plan without blocked= and busy=true. If a 'lease' still returns busy, that lead is already taken by another worker — do NOT retry it; pick the NEXT unblocked+unbusy plan from your 'chain conversions -n 10' list and lease that instead."
echo "[appleworm-mlx-only] multistream: launching $WORKERS workers against $URL"
for i in $(seq 0 $((WORKERS - 1))); do
  printf '%s\n' "$MULTI_STEER" | APPLEWORM_RUN_ID="mlx-w${i}-$$" node runner/hunt-mlx.mjs &
done
wait
