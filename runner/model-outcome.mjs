// Shared model-outcome ledger emitter — the ONE definition of the model_bench event schema + sinks,
// imported by BOTH the frontier orchestrator (hunt-orchestrator.mjs) and the MLX hunter (hunt-mlx.mjs)
// so the backend-comparison eval (adaptive-control `collectModelBenchmarkMetrics`) reads a single shape.
// Deliberately dependency-light: importing hunt-orchestrator to reuse its copy would run that module's
// load-time `resolveCodexRoute` probe, which hangs on a provider-less node (blastoise). Single source of
// truth per the rulebook — do not re-type the schema string, event type, project, or jsonl path elsewhere.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { appendJsonlLockedSync } from "./locked-file.mjs";

export const MODEL_OUTCOME_SCHEMA = "appleworm.model_outcome/v1";

// Emit one model_outcome event: a typed `model_outcome/recorded` row into data/hunt_events.jsonl via the
// mem binary (project model_bench_runs) AND a direct append to data/learning/model_bench_runs.jsonl.
// Caller passes its own `mem` binary path and `root`, so both the APPLEWORM_* and any other prefix work.
export function appendModelOutcomeEvent({ mem, root, payload, memTimeoutMs = 60000, maxRows, enabled } = {}) {
  if (enabled === undefined) enabled = process.env.APPLEWORM_MODEL_OUTCOME_LEDGER !== "0";
  if (!enabled) return false;
  if (!(maxRows > 0)) maxRows = Number(process.env.APPLEWORM_MODEL_BENCH_JSONL_MAX_ROWS) || 6000;
  const row = { schema: MODEL_OUTCOME_SCHEMA, ...payload };
  try {
    spawnSync(mem, [
      "hunt-log", "append",
      "--log", path.join(root, "data", "hunt_events.jsonl"),
      "--type", "model_outcome/recorded",
      "--payload", JSON.stringify(row),
      "--project", "model_bench_runs",
    ], { timeout: memTimeoutMs, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  } catch (e) {
    console.log(`[model-outcome] hunt-log append failed: ${String(e?.message || e).slice(0, 180)}`);
  }
  try {
    appendJsonlLockedSync(path.join(root, "data", "learning", "model_bench_runs.jsonl"), {
      ...row,
      unix: row.started_unix || Math.floor(Date.now() / 1000),
    }, { maxRows });
  } catch {}
  return true;
}
