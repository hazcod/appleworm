// APPLEWORM local model client (mlx-lm on the runtime host, OpenAI-compatible endpoint).
//
// POLICY — LOCAL-FIRST for capped-fallback survival. This module supports two modes:
//   1. Advisory helpers (default): do legwork that doesn't need frontier cognition — summarize /
//      compress / extract / dedup / pre-filter / ranking rationale / scaffolding / presentational
//      prose / first-draft analysis.
//   2. Capped-fallback hunt backend (runner/hunt-mlx.mjs): when Claude, Codex, AND Kimi K3 are all
//      unavailable, the local MLX model may run real hunt cycles under the same contract as the
//      frontier runners (prompt on stdin, transcript on stdout, one cycle per invocation).
//
// Frontier (Claude, or Codex when Claude is capped) remains the PRIMARY backend. HARD GUARDRAIL
// (CLAUDE.md TL;DR #5/#11): MLX output is NEVER authoritative by itself — never a final hunt verdict,
// EXPLOITABLE/dead/NEG classification, read-vs-write decision, Target-Flag capture judgment, PoC, or
// submission gate. A capped-fallback cycle may gather facts and produce runtime artifacts, but any
// package-ready claim must receive a frontier confirm before submission.
//
// Off by default. Enable with APPLEWORM_LOCAL_LLM=1. Endpoint from APPLEWORM_LOCAL_LLM_URL (default the local
// mlx_lm.server). Model-agnostic (APPLEWORM_LOCAL_LLM_MODEL). Every call is best-effort: on any failure it
// returns null so the caller falls back to its deterministic/frontier path — a helper, never a dependency.

const ENABLED = process.env.APPLEWORM_LOCAL_LLM === "1";
// DeepSeek oMLX endpoint (GLM :8899 retired 2026-12-24). SSOT: the ONE default, imported by mlx-agent.mjs so the port cannot drift again.
export const DEFAULT_LOCAL_LLM_URL = "http://127.0.0.1:8900/v1";
const BASE = (process.env.APPLEWORM_LOCAL_LLM_URL || DEFAULT_LOCAL_LLM_URL).replace(/\/+$/, "");
export const FAST_MODEL = process.env.APPLEWORM_LOCAL_LLM_FAST_MODEL || "mlx-community/Qwen2.5-14B-Instruct-4bit";
export const QUALITY_MODEL = process.env.APPLEWORM_LOCAL_LLM_QUALITY_MODEL || "mlx-community/Qwen3-Coder-30B-A3B-Instruct-3bit";
const DEFAULT_MODEL = process.env.APPLEWORM_LOCAL_LLM_MODEL || FAST_MODEL;
function modelFor(profile = "default", explicit = "") {
  if (explicit) return explicit;
  if (profile === "quality") return QUALITY_MODEL;
  if (profile === "fast") return FAST_MODEL;
  return DEFAULT_MODEL;
}
function intEnv(v, d) { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : d; }
const TIMEOUT_MS = intEnv(process.env.APPLEWORM_LOCAL_LLM_TIMEOUT_MS, 60000);
const HEALTH_TIMEOUT_MS = intEnv(process.env.APPLEWORM_LOCAL_LLM_HEALTH_TIMEOUT_MS, 3000);

export function localLLMEnabled() { return ENABLED; }
export function localLLMBase() { return BASE; }
export function localLLMModel(profile = "default") { return modelFor(profile); }

// Transient oMLX statuses worth a short poll-and-retry: 507 (the model was evicted under the
// memory ceiling — the GLM<->DeepSeek co-residency sawtooth; oMLX pages it back in), 503/429
// (server busy). Retrying absorbs the sawtooth instead of failing the whole hunt cycle, which
// would KeepAlive-respawn and re-send the full ~11K-token prompt (more load, worse). Tuned via
// APPLEWORM_LOCAL_LLM_RETRY_MAX / _RETRY_BASE_MS. Default: 6 retries, linear 3/6/9/12/15/18s (~63s window).
const RETRY_STATUSES = new Set([507, 503, 429]);
const RETRY_MAX = intEnv(process.env.APPLEWORM_LOCAL_LLM_RETRY_MAX, 6);
const RETRY_BASE_MS = intEnv(process.env.APPLEWORM_LOCAL_LLM_RETRY_BASE_MS, 3000);
function sleepMs(ms) { return new Promise((r) => setTimeout(r, ms)); }

// localLLMChatRaw returns the full OpenAI-compatible response object, including optional
// tool_calls, so callers can drive their own tool loop. Returns null on disabled/error/empty.
export async function localLLMChatRaw({ messages, tools, maxTokens = 512, temperature = 0, profile = "default", model = "", timeoutMs = TIMEOUT_MS } = {}) {
  if (!ENABLED || !messages) return null;
  const body = { model: modelFor(profile, model), messages, max_tokens: maxTokens, temperature };
  if (tools && tools.length) body.tools = tools;
  for (let attempt = 0; attempt <= RETRY_MAX; attempt++) {
    try {
      const res = await fetch(`${BASE}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : TIMEOUT_MS),
      });
      if (res.ok) return res.json();
      if (RETRY_STATUSES.has(res.status) && attempt < RETRY_MAX) {
        const wait = RETRY_BASE_MS * (attempt + 1);
        console.warn(`[local-llm] ${res.status} from ${BASE} (model evicted/busy); retry ${attempt + 1}/${RETRY_MAX} in ${wait}ms`);
        await sleepMs(wait);
        continue;
      }
      return null; // non-transient status, or retries exhausted
    } catch { return null; } // network/timeout error — not retried here
  }
  return null;
}

// localLLMHealthy resolves true only if the endpoint answers /models quickly. Callers should gate
// real requests on this so a down server costs a 3s probe, not a 60s hang.
export async function localLLMHealthy() {
  if (!ENABLED) return false;
  try {
    const res = await fetch(`${BASE}/models`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
    return res.ok;
  } catch { return false; }
}

// localLLMServedModel returns the id the server actually serves (data[0].id from /models), or null.
// Lets callers avoid hardcoding a model id that a server-side id bump would 404 on. Cached per base.
const _servedModelCache = new Map();
export async function localLLMServedModel(baseUrl = BASE) {
  if (!ENABLED) return null;
  const base = String(baseUrl || BASE).replace(/\/+$/, "");
  if (_servedModelCache.has(base)) return _servedModelCache.get(base);
  try {
    const res = await fetch(`${base}/models`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
    if (!res.ok) return null;
    const j = await res.json();
    const id = (j && j.data && j.data[0] && j.data[0].id) || null;
    if (id) _servedModelCache.set(base, id);
    return id;
  } catch { return null; }
}

// localLLMChat returns the assistant text, or null on disabled/timeout/error/empty. temperature 0 by
// default — these are deterministic transforms, not creative generation.
export async function localLLMChat({ system, user, maxTokens = 512, temperature = 0, profile = "default", model = "" } = {}) {
  if (!ENABLED || !user) return null;
  const messages = [];
  if (system) messages.push({ role: "system", content: String(system) });
  messages.push({ role: "user", content: String(user) });
  try {
    const res = await fetch(`${BASE}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: modelFor(profile, model), messages, max_tokens: maxTokens, temperature }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const j = await res.json();
    const text = j && j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
    return text ? String(text).trim() : null;
  } catch { return null; }
}
