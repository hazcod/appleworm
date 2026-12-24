#!/usr/bin/env node
// APPLEWORM MLX fallback hunter. Runs ONE unattended hunt cycle via the local MLX model
// (mlx_lm.server) when Claude, Codex, and Kimi K3 are all unavailable. Mirrors the
// contract of hunt-k3.mjs and hunt-codex.mjs: prompt on stdin, transcript on stdout.
//
// Run:  APPLEWORM_LOCAL_LLM=1 APPLEWORM_MLX_HUNT_PROFILE=fast node runner/hunt-mlx.mjs
//       APPLEWORM_CYCLES=1 APPLEWORM_LOCAL_LLM=1 node runner/hunt-mlx.mjs

import { execFileSync, spawnSync } from "node:child_process";
import { bashTimeoutCapMs, runBoundedCommand } from "./bounded-command.mjs";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { localLLMChatRaw, localLLMModel, localLLMEnabled, localLLMHealthy, localLLMServedModel } from "./local-llm.mjs";
import { hunterSourceWriteGate } from "./hunter-source-sandbox.mjs";
import { appendJsonlLockedSync } from "./locked-file.mjs";
import {
  STATEFUL_INSTRUMENTATION_CONTRACT,
  MACOS_HARNESS_LINK_CONTRACT,
  MACOS_OBSERVER_COMMAND_CONTRACT,
  ZSH_HARNESS_SAFETY_CONTRACT,
  BLOCKING_CALL_DEADLINE_CONTRACT,
  COREDEVICE_JSON_OUTPUT_CONTRACT,
  QUICKLOOK_MANAGED_HOST_CONTRACT,
  QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT,
  VERIFY_VM_POC_PATH_CONTRACT,
  PARSER_DEAD_CODE_GATE,
  UNBOUNDED_SEARCH_CONTRACT,
  YIELD_PLAN_FETCH_CONTRACT,
  LOOP_ENGINEERING_CONTRACT,
  AGENTIC_REVIEW_LANE_CONTRACT,
  META_EVOLUTION_OBSERVE_CONTRACT,
  VARIANT_STAGING_CONTRACT,
  HUNTER_SOURCE_MAINTENANCE_CONTRACT,
} from "./hunter-contracts.mjs";
import { appendModelOutcomeEvent, checkerVerifiedGate0 } from "./model-outcome.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base.md");
const MLX_HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base-mlx.md");
const MLX_HUNT_LOG_DIR = path.join(ROOT, "data", "learning", "mlx-hunt");
const MLX_SERVER_SCRIPT = path.join(ROOT, "scripts", "mlx-server.sh");
const HUNT_LOCK_FILE = path.join(ROOT, "data", "APPLEWORM_MLX_HUNT_LOCK");
const RUN_ID = process.env.APPLEWORM_RUN_ID || `mlx-${Date.now()}-${process.pid}`;

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0);
// MLX turns are expensive (30B quality ~5-15 tok/s). Keep the default budget
// tight so the model is forced to act rather than endlessly context-gather, but
// leave room to close: a conversion cycle spends ~14 turns reading the PoC and
// running verify-vm, then needs turns to observe + done/escalate. 16 hit the cap
// right after verify-vm and recorded nothing; 24 gives the closing turns.
const MAX_TURNS = Math.min(positiveInt(process.env.APPLEWORM_MAX_TURNS, 24), 120);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, 45000);
const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 4000);
// MLX fallback hunt cycles need a model that actually emits tool_calls through
// mlx_lm.server. Qwen2.5-14B-Instruct-4bit claims finish_reason=tool_calls but
// returns an empty message; Qwen3-Coder-30B-A3B-Instruct-3bit works. Default to
// the quality profile for hunt cycles; advisory/ondemand work can stay on fast.
const MLX_HUNT_PROFILE = process.env.APPLEWORM_MLX_HUNT_PROFILE || "quality";
// Latest-beta SIP-on verify-vm base; exported by scripts/appleworm-mlx-only.sh via
// scripts/latest-sipon-base.sh (SSOT). The literal is only the direct-invocation fallback.
const SIPON_BASE = process.env.APPLEWORM_SIPON_BASE || "macos-27.4-26d5036l-sipon";
// Keep tool results short; the 30B model is slow and long histories bloat prompts.
const TOOL_OUT_CAP = positiveInt(process.env.APPLEWORM_MLX_TOOL_CAP, 1500);
const BASH_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MLX_BASH_TIMEOUT_MS, 300000);
// GLM (and other thinking models) spend the output budget on reasoning_content first, so a low
// max_tokens starves the final content/tool_calls and returns an empty message. The oMLX server
// clamps internally, so default to the full 1M-token context ceiling; APPLEWORM_MLX_MAX_TOKENS overrides.
const MLX_MAX_TOKENS = positiveInt(process.env.APPLEWORM_MLX_MAX_TOKENS, 1000000);
// Thinking-model sampling: keep >=0.4 so hypothesis diversity survives, low enough to curb
// confident-but-wrong confabulated symbols. (Grounding real tool output in-context is the stronger lever.)
const MLX_TEMPERATURE = (() => { const t = Number(process.env.APPLEWORM_MLX_TEMPERATURE); return Number.isFinite(t) && t >= 0 && t <= 2 ? t : 0.4; })();

const PROJECT_MEMORY_FILES = [
  path.join(ROOT, "AGENTS.md"),
  path.join(ROOT, "CLAUDE.md"),
];
function loadProjectMemory() {
  const parts = [];
  for (const fp of PROJECT_MEMORY_FILES) {
    try {
      parts.push(`<!-- ${path.basename(fp)} -->\n` + fs.readFileSync(fp, "utf8"));
    } catch {}
  }
  return parts.join("\n\n");
}

function clipText(s, max = TOOL_OUT_CAP) {
  s = String(s || "");
  if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
  return s.slice(0, max) + `\n…[${s.length - max} more chars truncated]`;
}

function mem(args, max = PROMPT_MEM_MAX) {
  try {
    return clipText(execFileSync(MEM, args, {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_CMD_TIMEOUT_MS,
    }), max);
  } catch { return "(memory unavailable)"; }
}

function buildPrompt() {
  const compact = fs.existsSync(MLX_HUNTER_BASE_PROMPT_FILE);
  let base = compact
    ? fs.readFileSync(MLX_HUNTER_BASE_PROMPT_FILE, "utf8")
    : "(MLX compact hunter prompt missing)";
  if (!compact) {
    console.warn(`[mlx] ${MLX_HUNTER_BASE_PROMPT_FILE} missing; falling back to full prompt`);
    try { base = fs.readFileSync(HUNTER_BASE_PROMPT_FILE, "utf8"); } catch {}
  }
  const recall = mem(["recall"]);
  if (!compact) {
    return base
      .replace(/\$\{MEM\}/g, MEM)
    .replace(/\$\{RUNTIME_ROOT\}/g, ROOT)
    .replace(/\$\{RUNTIME_HOSTNAME\}/g, os.hostname())
      .replace(/\$\{STATEFUL_INSTRUMENTATION_CONTRACT\}/g, STATEFUL_INSTRUMENTATION_CONTRACT)
      .replace(/\$\{MACOS_HARNESS_LINK_CONTRACT\}/g, MACOS_HARNESS_LINK_CONTRACT)
      .replace(/\$\{MACOS_OBSERVER_COMMAND_CONTRACT\}/g, MACOS_OBSERVER_COMMAND_CONTRACT)
      .replace(/\$\{ZSH_HARNESS_SAFETY_CONTRACT\}/g, ZSH_HARNESS_SAFETY_CONTRACT)
      .replace(/\$\{BLOCKING_CALL_DEADLINE_CONTRACT\}/g, `${BLOCKING_CALL_DEADLINE_CONTRACT}\n${VERIFY_VM_POC_PATH_CONTRACT}`)
      .replace(/\$\{COREDEVICE_JSON_OUTPUT_CONTRACT\}/g, COREDEVICE_JSON_OUTPUT_CONTRACT)
      .replace(/\$\{QUICKLOOK_MANAGED_HOST_CONTRACT\}/g, QUICKLOOK_MANAGED_HOST_CONTRACT)
      .replace(/\$\{QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT\}/g, QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT)
      .replace(/\$\{PARSER_DEAD_CODE_GATE\}/g, PARSER_DEAD_CODE_GATE)
      .replace(/\$\{UNBOUNDED_SEARCH_CONTRACT\}/g, UNBOUNDED_SEARCH_CONTRACT)
      .replace(/\$\{YIELD_PLAN_FETCH_CONTRACT\}/g, YIELD_PLAN_FETCH_CONTRACT)
      .replace(/\$\{LOOP_ENGINEERING_CONTRACT\}/g, LOOP_ENGINEERING_CONTRACT)
      .replace(/\$\{AGENTIC_REVIEW_LANE_CONTRACT\}/g, AGENTIC_REVIEW_LANE_CONTRACT)
      .replace(/\$\{META_EVOLUTION_OBSERVE_CONTRACT\}/g, META_EVOLUTION_OBSERVE_CONTRACT)
      .replace(/\$\{VARIANT_STAGING_CONTRACT\}/g, VARIANT_STAGING_CONTRACT)
      .replace(/\$\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\}/g, HUNTER_SOURCE_MAINTENANCE_CONTRACT)
      .replace(/\$\{DYNAMIC_CONTEXT\}/g, "")
      .replace(/\$\{COVERAGE_GAPS\}/g, "")
      .replace(/\$\{RECALL\}/g, recall);
  }
  return base
    .replace(/\$\{MEM\}/g, MEM)
    .replace(/\$\{RUNTIME_ROOT\}/g, ROOT)
    .replace(/\$\{RUNTIME_HOSTNAME\}/g, os.hostname())
    .replace(/\$\{COVERAGE_GAPS\}/g, "")
    .replace(/\$\{RECALL\}/g, recall);
}

function acquireHuntLock() {
  try {
    fs.mkdirSync(path.dirname(HUNT_LOCK_FILE), { recursive: true });
    fs.writeFileSync(HUNT_LOCK_FILE, `${process.pid}\n`);
  } catch (e) {
    console.warn("[mlx] could not write hunt lock:", e?.message || e);
  }
}

function releaseHuntLock() {
  try { fs.rmSync(HUNT_LOCK_FILE, { force: true }); } catch {}
}

function compactProjectMemory() {
  return `APPLEWORM MLX fallback policy (full rulebook in ./AGENTS.md + ./CLAUDE.md):
- Gate-0 only: findings need a runtime artifact (crash/panic .ips, FAR, dtrace, FLAG_CAPTURED, captured protected side-effect). Static-only is a HOLD.
- Do not edit APPLEWORM source/control-plane files (runner/, scripts/, cmd/, internal/, skills/, AGENTS.md, CLAUDE.md). Record source defects in work/overseer-source-requests/.
- Verify every claim at runtime. The local model is non-authoritative; any package-ready claim needs a frontier (Claude/Codex/K3) confirm.
- Work only inside ${ROOT}. Use the provided tools for bounded fact gathering and runtime verification.`;
}

// Gate-0: refuse to persist a "finding" unless it carries a runtime artifact.
const ARTIFACT_RE = /(\.ips\b|EXC_BAD_ACCESS|KERN_INVALID|SIGSEGV|SIGBUS|SIGABRT|EXC_ARM_MTE|\bpanic\b|dtrace|FAR=0x[0-9a-f]|faulting (thread|function)|FLAG_CAPTURED|Target Flag|_COMM_PAGE_ASB_TARGET|tccutil flag check|User: modified|System: modified)/i;
function gate0(input) {
  const tool = input?.tool_name;
  const fp = input?.tool_input?.file_path || "";
  if ((tool === "Write" || tool === "Edit") && /findings?\//i.test(fp)) {
    const content = input?.tool_input?.content || input?.tool_input?.new_string || "";
    if (!ARTIFACT_RE.test(content)) {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: "GATE-0: a finding needs a runtime artifact (Target Flag / crash IPS / FAR / dtrace / observed side-effect). Static-only is a HOLD, not a finding.",
        },
      };
    }
  }
  return {};
}

function ensureMLXServer() {
  if (!localLLMEnabled()) {
    console.error("[mlx] APPLEWORM_LOCAL_LLM is not set to 1");
    return false;
  }
  try {
    const r = spawnSync(MLX_SERVER_SCRIPT, ["ensure"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 120000,
      env: { ...process.env, APPLEWORM_MLX_PROFILE: MLX_HUNT_PROFILE },
    });
    if (r.error) {
      console.error("[mlx] mlx-server.sh ensure spawn error:", r.error.message);
      return false;
    }
    if (r.status !== 0) {
      console.error("[mlx] mlx-server.sh ensure failed:", r.stderr || r.stdout || "unknown");
      return false;
    }
    console.log("[mlx]", (r.stdout || "").trim());
  } catch (e) {
    console.error("[mlx] mlx-server.sh ensure exception:", e?.message || e);
    return false;
  }
  return true;
}

function resolveUnderRoot(candidate) {
  const target = path.isAbsolute(candidate) ? path.resolve(candidate) : path.resolve(ROOT, candidate);
  if (target !== ROOT && !target.startsWith(`${ROOT}${path.sep}`)) {
    throw new Error(`path '${candidate}' is outside the project root`);
  }
  return target;
}

const READ_DENY = [/\.ssh\//, /Keychains\//, /\/claude\.txt$/, /\.aws\//, /\.gnupg\//, /id_(rsa|ed25519)/, /\.env$/];
function denied(p) { return READ_DENY.some((re) => re.test(p)); }

// Track failed reads per cycle so the model is not allowed to burn turns
// repeating the same missing/binary/denied read.
const FAILED_READS = new Set();
function readCacheKey(path, off, lim) { return `${path}:${off}:${lim}`; }

// Track appleworm-mem calls the model is prone to repeat despite prompt instructions.
let LAST_LEASE_ARGS = null;
let LAST_LEASE_RESULT = null;
// Track the TERMINAL fold GLM records this cycle (structured, read from the mem CLI args it passes —
// never prose). A later observe-hold re-opens a plain-hold fold but CANNOT clear a killed-fp
// (append-only false_positives.jsonl) or a walled lead (terminal), so the checker re-open must know
// which fold it faces to report honestly whether it actually re-opened the lead.
let LAST_FOLD_OUTCOME = null;   // the -outcome value of GLM's observe this cycle
let LAST_FOLD_WALLED = false;   // GLM walled the lead (observe -wall-lead / escalate-close -wall)

// Track exact tool-call repeats and high-level call budgets per cycle.
let RECENT_CALLS = new Set();
let OBSERVE_COUNT = 0;
const MAX_OBSERVE_PER_CYCLE = 1;

function toolCallKey(name, args) {
  try { return name + "::" + JSON.stringify(args); } catch { return name + "::" + String(args); }
}

const INSPECT_TOOLS = {
  file: ["file", "%F"],
  nm: ["nm", "-arch", "arm64", "%F"],
  "otool-l": ["otool", "-l", "%F"],
  "otool-tv": ["otool", "-tV", "%F"],
  strings: ["strings", "-n", "6", "%F"],
  lipo: ["lipo", "-info", "%F"],
};
const INSPECT_ROOTS = ["/System/", "/usr/lib/", "/usr/bin/", "/usr/sbin/", "/Applications/", "/Library/", `${ROOT}/`];
function inspectable(p) {
  const r = path.resolve(p);
  return INSPECT_ROOTS.some((root) => r.startsWith(root));
}

function bashDeny(command) {
  const trimmed = String(command || "").trim();
  const deny = [
    /^\s*sudo\b/i,
    /^\s*rm\s+-rf\s+/i,
    /^\s*rm\s+\*\s*$/,
    /^\s*rm\s+['"]?\*['"]?\s*$/,
    /^\s*git\s+rebase\b/i,
    /^\s*git\s+reset\s+--hard\b/i,
    /^\s*git\s+push\s+--force\b/i,
    /^\s*git\s+push\s+-f\b/i,
  ];
  return deny.some((re) => re.test(trimmed));
}

function shellQuote(args) {
  return args.map((a) => `"${String(a).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(" ");
}

function parseApplewormMemArgs(argString) {
  // Split by whitespace respecting double quotes; safe for the appleworm-mem CLI.
  const args = [];
  let current = "";
  let inQuote = false;
  for (const ch of String(argString || "")) {
    if (ch === '"') {
      inQuote = !inQuote;
    } else if (/\s/.test(ch) && !inQuote) {
      if (current) { args.push(current); current = ""; }
    } else {
      current += ch;
    }
  }
  if (current) args.push(current);
  return args;
}

const TOOLS_SCHEMA = [
  { type: "function", function: { name: "Read", description: "Read a UTF-8 file under the project root. Args: path (relative or absolute under root), offset (1-based line, optional), limit (lines, optional, default 200).", parameters: { type: "object", properties: { path: { type: "string" }, offset: { type: "integer" }, limit: { type: "integer" } }, required: ["path"] } } },
  { type: "function", function: { name: "Grep", description: "Search under the project root with ripgrep/grep. Args: pattern, path (optional, default root), max (optional).", parameters: { type: "object", properties: { pattern: { type: "string" }, path: { type: "string" }, max: { type: "integer" } }, required: ["pattern"] } } },
  { type: "function", function: { name: "Glob", description: "List files matching a glob under the project root. Args: pattern.", parameters: { type: "object", properties: { pattern: { type: "string" } }, required: ["pattern"] } } },
  { type: "function", function: { name: "Bash", description: "Run a shell command with cwd=ROOT and a timeout. Args: command. Denied: sudo, rm -rf, rm *, git rebase, git reset --hard, git push --force.", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } } },
  { type: "function", function: { name: "Write", description: "Write a file under the project root. Args: path, content.", parameters: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } }, required: ["path", "content"] } } },
  { type: "function", function: { name: "Edit", description: "Exact replacement in a file under the project root. Args: path, old_string, new_string.", parameters: { type: "object", properties: { path: { type: "string" }, old_string: { type: "string" }, new_string: { type: "string" } }, required: ["path", "old_string", "new_string"] } } },
  { type: "function", function: { name: "ApplewormMem", description: "Run the appleworm-mem binary. Args: args (a single string passed to appleworm-mem, e.g. 'recall' or 'observe -lead x -outcome hold').", parameters: { type: "object", properties: { args: { type: "string" } }, required: ["args"] } } },
  { type: "function", function: { name: "Inspect", description: "Read-only binary inspection using allowlisted tools: file, nm, otool-l, otool-tv, strings, lipo. Args: path, tool.", parameters: { type: "object", properties: { path: { type: "string" }, tool: { type: "string" } }, required: ["path", "tool"] } } },
  { type: "function", function: { name: "done", description: "End the cycle and print a summary. Args: summary.", parameters: { type: "object", properties: { summary: { type: "string" } }, required: ["summary"] } } },
  { type: "function", function: { name: "escalate", description: "End the cycle and request frontier review. Args: reason, findings.", parameters: { type: "object", properties: { reason: { type: "string" }, findings: { type: "string" } }, required: ["reason", "findings"] } } },
];

function isBinaryContent(s) {
  if (s.length === 0) return false;
  let nonPrintable = 0;
  for (let i = 0; i < Math.min(s.length, 4096); i++) {
    const c = s.charCodeAt(i);
    if (c === 0) return true; // null byte is definitive
    if (c < 0x09 || (c > 0x0d && c < 0x20)) nonPrintable++;
  }
  return nonPrintable / Math.min(s.length, 4096) > 0.1;
}

function runRead(args) {
  const target = resolveUnderRoot(args.path);
  const rel = path.relative(ROOT, target);
  if (denied(target)) return "error: denied (secret path)";
  const off = Math.max(1, positiveInt(args.offset, 1));
  const lim = Math.max(1, positiveInt(args.limit, 200));
  const key = readCacheKey(rel, off, lim);
  if (FAILED_READS.has(key)) return `error: already failed to read ${rel}; do not retry the same path/offset/limit`;
  let text;
  try { text = fs.readFileSync(target, "utf8"); }
  catch (e) {
    FAILED_READS.add(key);
    return `error: ${clipText(e?.message || String(e), 200)}`;
  }
  if (isBinaryContent(text)) {
    FAILED_READS.add(key);
    return `error: ${rel} appears to be a binary file; Read text files only`;
  }
  const lines = text.split("\n").slice(off - 1, off - 1 + lim);
  return clipText(lines.map((l, i) => `${off + i}\t${l}`).join("\n"));
}

function runGrep(args) {
  const pattern = String(args.pattern || "");
  if (!pattern) return "error: empty pattern";
  const rel = String(args.path || ".");
  const target = path.resolve(ROOT, rel);
  if (target !== ROOT && !target.startsWith(`${ROOT}${path.sep}`)) return "error: grep confined to the project root";
  const max = Math.max(1, positiveInt(args.max, 60));
  const rg = ["rg", "-n", "--no-heading", "-m", String(max), "-e", pattern, target];
  const gp = ["grep", "-rnE", "-m", String(max), pattern, target];
  for (const argv of [rg, gp]) {
    try { return clipText(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
    catch (e) { if (e?.status === 1 && !e?.stderr) return "(no matches)"; }
  }
  return "(no matches or search unavailable)";
}

function runGlob(args) {
  const pattern = String(args.pattern || "").replace(/^\.?\/+/, "");
  if (!pattern) return "error: empty pattern";
  try {
    // Fully-literal path (no wildcard): resolve it directly.
    if (!/[*?[]/.test(pattern)) {
      const p = path.resolve(ROOT, pattern);
      if (p !== ROOT && !p.startsWith(`${ROOT}${path.sep}`)) return "error: glob confined to the project root";
      return fs.existsSync(p) ? (path.relative(ROOT, p) || ".") : "(no matches)";
    }
    // Walk from the literal prefix (segments before the first wildcard) so a wildcard in a
    // DIRECTORY component (e.g. skills/*/SKILL.md) works, not just one in the basename.
    const litSegs = [];
    for (const s of pattern.split("/")) { if (/[*?[]/.test(s)) break; litSegs.push(s); }
    const baseDir = path.resolve(ROOT, litSegs.join("/") || ".");
    if (baseDir !== ROOT && !baseDir.startsWith(`${ROOT}${path.sep}`)) return "error: glob confined to the project root";
    // Glob -> regex over the ROOT-relative path: ** crosses '/', * and ? stay within one segment.
    const re = new RegExp("^" + pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*\*/g, "\u0000")
      .replace(/\*/g, "[^/]*")
      .replace(/\?/g, "[^/]")
      .replace(/\u0000/g, ".*") + "$");
    const SKIP = new Set([".git", "node_modules", ".gocache", ".cache"]);
    const MAX_MATCHES = 2000, MAX_SCAN = 200000;
    const matches = [];
    let scanned = 0;
    const walk = (dir) => {
      if (matches.length >= MAX_MATCHES || scanned >= MAX_SCAN) return;
      let ents;
      try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of ents) {
        if (matches.length >= MAX_MATCHES || scanned >= MAX_SCAN) return;
        if (SKIP.has(e.name)) continue;
        const p = path.join(dir, e.name);
        const rel = path.relative(ROOT, p);
        scanned++;
        if (re.test(rel)) matches.push(rel);
        if (e.isDirectory()) walk(p);
      }
    };
    walk(baseDir);
    return matches.length ? clipText(matches.sort().join("\n")) : "(no matches)";
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runBash(args) {
  const command = String(args.command || "");
  if (bashDeny(command)) return `error: command '${command}' is denied by the safety policy`;
  try {
    // Bounded + process-group kill: a timeout must reap grandchildren too, or they reparent to
    // pid 1 and burn CPU for hours (2026-10-27 orphaned-grep incident).
    const r = runBoundedCommand("bash", ["-c", command], {
      cwd: ROOT,
      timeoutMs: BASH_TIMEOUT_MS,
      capMs: bashTimeoutCapMs(),
      maxBuffer: 16 * 1024 * 1024,
    });
    const out = [];
    if (r.stdout) out.push(r.stdout);
    if (r.stderr) out.push("[stderr] " + r.stderr);
    if (r.timedOut) out.push(`[error] timed out after ${r.effectiveTimeoutMs}ms${r.orphansReaped ? "; descendant tree reaped" : "; descendant tree still alive"}`);
    else if (r.error) out.push("[error] " + r.error.message);
    if (r.status !== 0 && !r.error && !r.timedOut) out.push(`[exit=${r.status}]`);
    return clipText(out.join("\n"));
  } catch (e) { return `error: ${clipText(e?.message || String(e), 400)}`; }
}

function runWrite(args) {
  const target = resolveUnderRoot(args.path);
  try {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, String(args.content || ""));
    return `wrote ${path.relative(ROOT, target)} (${Buffer.byteLength(String(args.content || ""))} bytes)`;
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runEdit(args) {
  const target = resolveUnderRoot(args.path);
  try {
    const text = fs.readFileSync(target, "utf8");
    const oldStr = String(args.old_string || "");
    const newStr = String(args.new_string || "");
    if (!text.includes(oldStr)) return "error: old_string not found";
    fs.writeFileSync(target, text.replace(oldStr, newStr));
    return `edited ${path.relative(ROOT, target)}`;
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runApplewormMem(args) {
  const argString = String(args.args || "");
  const parsed = parseApplewormMemArgs(argString);

  // Record the terminal fold type GLM is recording, read structurally from the CLI verb+flags (not
  // prose), so the post-cycle checker re-open knows whether a plain observe-hold can re-open the lead.
  if (parsed[0] === "observe") {
    const oi = parsed.indexOf("-outcome");
    if (oi >= 0 && parsed[oi + 1]) LAST_FOLD_OUTCOME = parsed[oi + 1];
    if (parsed.includes("-wall-lead")) LAST_FOLD_WALLED = true;
  } else if (parsed[0] === "escalate-close" && parsed.includes("-wall")) {
    LAST_FOLD_WALLED = true;
  }

  // Hard guardrails: the local model often repeats commands despite prompt rules.
  if (parsed[0] === "recall") {
    return "RECALL_SUPPRESSED: the current memory is already embedded in the system prompt. Do not run recall again. Proceed to lease a lead.";
  }
  if (parsed[0] === "lease") {
    const leaseKey = argString.trim();
    if (LAST_LEASE_ARGS === leaseKey) {
      return `LEASE_SUPPRESSED: you already attempted this exact lease. Result was: ${clipText(LAST_LEASE_RESULT, 300)}\nDo not lease again with the same arguments. Proceed to the next step (read a skill, run verify-gate, or call done/escalate).`;
    }
    LAST_LEASE_ARGS = leaseKey;
    try {
      LAST_LEASE_RESULT = clipText(execFileSync(MEM, parsed, {
        encoding: "utf8",
        maxBuffer: 8 * 1024 * 1024,
        timeout: MEM_CMD_TIMEOUT_MS,
      }));
      return LAST_LEASE_RESULT;
    } catch (e) {
      LAST_LEASE_RESULT = clipText([e.stdout, e.stderr && "[stderr] " + e.stderr, e.message && "[error] " + e.message].filter(Boolean).join("\n") || "error: appleworm-mem failed", 2000);
      return LAST_LEASE_RESULT;
    }
  }

  try {
    return clipText(execFileSync(MEM, parsed, {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_CMD_TIMEOUT_MS,
    }));
  } catch (e) {
    const parts = [];
    if (e.stdout) parts.push(e.stdout);
    if (e.stderr) parts.push("[stderr] " + e.stderr);
    if (e.message) parts.push("[error] " + e.message);
    return clipText(parts.join("\n") || "error: appleworm-mem failed", 2000);
  }
}

function runInspect(args) {
  const tool = String(args.tool || "");
  const tpl = INSPECT_TOOLS[tool];
  if (!tpl) return `error: unknown inspect tool '${tool}' (allowed: ${Object.keys(INSPECT_TOOLS).join(", ")})`;
  const target = path.resolve(String(args.path || ""));
  if (!inspectable(target)) return `error: '${target}' not in an inspectable root`;
  if (denied(target)) return "error: target is denied (secret path)";
  const argv = tpl.map((a) => (a === "%F" ? target : a));
  try { return clipText(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
  catch (e) { return `error: ${clipText(e?.stderr || e?.message || String(e), 400)}`; }
}

function safeJSON(s) { try { return JSON.parse(s || "{}"); } catch { return {}; } }

function parseParams(block) {
  const args = {};
  for (const p of String(block).matchAll(/<parameter=([\w.-]+)>\s*([\s\S]*?)\s*<\/parameter>/g)) args[p[1]] = p[2].trim();
  return args;
}

function parseToolCallsFromContent(content) {
  // Strip reasoning/think blocks first so CoT inside them is never mis-parsed as a tool call.
  const s = String(content || "").replace(/<think>[\s\S]*?<\/think>/gi, "").replace(/<reasoning>[\s\S]*?<\/reasoning>/gi, "");
  const out = [];
  for (const m of s.matchAll(/<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g)) {
    try { const j = JSON.parse(m[1]); if (j && j.name) { out.push({ name: j.name, args: j.arguments || j.parameters || {} }); continue; } } catch {}
    const fm = m[1].match(/<function=([\w.-]+)>/); if (fm) out.push({ name: fm[1], args: parseParams(m[1]) });
  }
  for (const m of s.matchAll(/<function=([\w.-]+)>([\s\S]*?)<\/function>/g)) out.push({ name: m[1], args: parseParams(m[2]) });
  const seen = new Set(), uniq = [];
  for (const c of out) { const k = c.name + JSON.stringify(c.args); if (!seen.has(k)) { seen.add(k); uniq.push(c); } }
  return uniq;
}

function toolCallsFromMessage(msg) {
  const structured = Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0;
  if (structured) {
    return msg.tool_calls.map((c) => ({
      id: c.id,
      name: c.function?.name,
      args: safeJSON(c.function?.arguments),
      structured: true,
    }));
  }
  return parseToolCallsFromContent(msg.content).map((c, idx) => ({
    id: `content-${idx}`,
    name: c.name,
    args: c.args,
    structured: false,
  }));
}

function runTool(call) {
  const name = call.name;
  const args = call.args || {};
  try {
    switch (name) {
      case "Read": return runRead(args);
      case "Grep": return runGrep(args);
      case "Glob": return runGlob(args);
      case "Bash": return runBash(args);
      case "Write": return runWrite(args);
      case "Edit": return runEdit(args);
      case "ApplewormMem": return runApplewormMem(args);
      case "Inspect": return runInspect(args);
      case "done": return { __control: "done", summary: String(args.summary || "") };
      case "escalate": return { __control: "escalate", reason: String(args.reason || ""), findings: String(args.findings || "") };
      default: return `error: unknown tool '${name}'`;
    }
  } catch (e) {
    // A tool handler threw (e.g. resolveUnderRoot on a path outside the project root, or a bad arg).
    // Return it as a tool-result ERROR so the model sees the reason and retries with a valid path/arg
    // in the same cycle. A thrown tool error must NOT be cycle-fatal -- it was: resolveUnderRoot
    // path-rejects propagated up and killed the whole cycle (+30s backoff), 8/155 mlx cycle errors.
    return `error: ${String(e?.message || e)}`;
  }
}

function hooksAllow(input) {
  for (const hook of [hunterSourceWriteGate(ROOT), gate0]) {
    const result = hook(input);
    if (result?.hookSpecificOutput?.permissionDecision === "deny") {
      return { ok: false, reason: result.hookSpecificOutput.permissionDecisionReason };
    }
  }
  return { ok: true };
}

async function runMLXChat(messages) {
  const model = localLLMModel(MLX_HUNT_PROFILE);
  const bodySize = JSON.stringify({ messages, tools: TOOLS_SCHEMA }).length;
  console.log(`[mlx] chat request body ${bodySize} chars (~${Math.floor(bodySize / 4)} tokens) model=${model}`);
  // Quality (30B) on the runtime host can need more than the default 60s for prompt processing
  // plus generation; give it a long leash while still bounding the turn.
  const data = await localLLMChatRaw({
    messages,
    tools: TOOLS_SCHEMA,
    maxTokens: MLX_MAX_TOKENS,
    temperature: MLX_TEMPERATURE,
    profile: MLX_HUNT_PROFILE,
    model,
    timeoutMs: 180000,
  });
  if (!data) throw new Error("MLX server returned empty / null");
  const msg = data?.choices?.[0]?.message;
  if (!msg) throw new Error("MLX server returned empty message");
  const out = { role: "assistant", content: msg.content || "" };
  if (Array.isArray(msg.tool_calls) && msg.tool_calls.length) out.tool_calls = msg.tool_calls;
  return out;
}

// ---- Adversarial self-confirm checker (same served DeepSeek via oMLX) --------------------------
// After a cycle ends in done/escalate, an adversarial pass by the SAME served DeepSeek (frontier-tier self-confirm per CLAUDE.md MLX policy; GLM retired 2026-12-24) reviews the hunter's
// cited evidence and emits a JSON verdict that populates the correctness fields on the model_outcome
// row (false_negative / prerequisite_overclaim / impact_overclaim / precision_after_checker + verdict).
// Text-only, no tools. On any error/parse-fail the fields are left UNSET (missing checker = HOLD).
const CHECKER_ENABLED = process.env.APPLEWORM_MLX_CHECKER_ENABLED !== "0";
const CHECKER_URL = (process.env.APPLEWORM_MLX_CHECKER_URL || "http://127.0.0.1:8900/v1").replace(/\/+$/, "");
const CHECKER_MODEL_DEFAULT = "DeepSeek-V4.1-Flash-1214-Abliterated"; // last-resort fallback if /models is unreachable
let CHECKER_MODEL_RESOLVED = "";
// Resolve the checker model id: explicit env override wins; else DERIVE from the server's /models
// (a server-side id bump would otherwise 404 the checker -> runChecker ok:false -> checkerFoldVerdict
// block=false, silently failing the in-cycle fold-gate OPEN); else the pinned default. Cached per run.
async function resolveCheckerModel() {
  if (CHECKER_MODEL_RESOLVED) return CHECKER_MODEL_RESOLVED;
  CHECKER_MODEL_RESOLVED = process.env.APPLEWORM_MLX_CHECKER_MODEL
    || (await localLLMServedModel(CHECKER_URL))
    || CHECKER_MODEL_DEFAULT;
  return CHECKER_MODEL_RESOLVED;
}
const CHECKER_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MLX_CHECKER_TIMEOUT_MS, 240000);
// DeepSeek is a reasoning model: it emits a long <think> before the JSON verdict. 8192 tokens truncated
// mid-think on complex findings (observed: 117s/170s runs hitting max_tokens, NOT the 240s timeout) ->
// reasoning-only response, no content -> the fold-gate silently no-opped. 10000 @ ~50 tok/s ≈ 200s, still
// under the op-timeout, lets the think finish + emit JSON WITHOUT capping reasoning quality. Call-site
// value (not read from the prompt .md); tune via APPLEWORM_MLX_CHECKER_MAX_TOKENS.
const CHECKER_MAX_TOKENS = positiveInt(process.env.APPLEWORM_MLX_CHECKER_MAX_TOKENS, 10000);
const CHECKER_PROMPT_PATH = path.join(ROOT, "runner", "mlx-checker-prompt.md");
let CHECKER_PROMPT_CACHE;

function loadCheckerPrompt() {
  if (CHECKER_PROMPT_CACHE !== undefined) return CHECKER_PROMPT_CACHE;
  try {
    const md = fs.readFileSync(CHECKER_PROMPT_PATH, "utf8");
    const sysM = md.match(/##\s*SYSTEM prompt[^\n]*\n+```[^\n]*\n([\s\S]*?)\n```/);
    const system = sysM ? sysM[1].trim() : "";
    const shots = [];
    for (const m of md.matchAll(/###[^\n]*\n([\s\S]*?)```json\s*\n([\s\S]*?)\n```/g)) {
      const prose = m[1].trim().slice(0, 1200);
      const json = m[2].trim();
      if (prose && json) { try { JSON.parse(json); shots.push({ prose, json }); } catch {} }
    }
    CHECKER_PROMPT_CACHE = system ? { system, shots } : null;
  } catch { CHECKER_PROMPT_CACHE = null; }
  return CHECKER_PROMPT_CACHE;
}

function parseCheckerJSON(s) {
  const t = String(s || "").trim();
  try { return JSON.parse(t); } catch {}
  // Fallback: keep the LAST balanced top-level {...} (reasoning may precede the JSON).
  let depth = 0, start = -1, best = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === "{") { if (depth === 0) start = i; depth++; }
    else if (c === "}") { if (depth > 0) { depth--; if (depth === 0 && start >= 0) { try { best = JSON.parse(t.slice(start, i + 1)); } catch {} } } }
  }
  return best;
}

async function runChecker({ taskClass, outcome, headline, evidence }) {
  const prompt = loadCheckerPrompt();
  if (!prompt) return { ok: false, reason: "no-checker-prompt" };
  const messages = [{ role: "system", content: prompt.system }];
  for (const s of prompt.shots.slice(0, 3)) {
    messages.push({ role: "user", content: `EVIDENCE:\n${s.prose}\n\nReview per your rubric. Emit the JSON object only.` });
    messages.push({ role: "assistant", content: s.json });
  }
  messages.push({ role: "user", content:
    `TASK_CLASS: ${taskClass}\nHUNTER_OUTCOME: ${outcome}\nHEADLINE: ${headline}\n\n` +
    `EVIDENCE (the only facts you may use):\n${evidence}\n\nReview per your rubric. Emit the JSON object only.` });
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), CHECKER_TIMEOUT_MS);
  const checkerModel = await resolveCheckerModel();
  let res;
  try {
    res = await fetch(`${CHECKER_URL}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer local" },
      body: JSON.stringify({ model: checkerModel, messages, temperature: 0.3, top_p: 0.9, max_tokens: CHECKER_MAX_TOKENS, stream: false }),
      signal: ctrl.signal,
    });
  } catch (e) {
    return { ok: false, reason: `unreachable:${String(e?.message || e).slice(0, 100)}` };
  } finally { clearTimeout(to); }
  if (!res.ok) return { ok: false, reason: `http-${res.status}` };
  let data;
  try { data = await res.json(); } catch { return { ok: false, reason: "bad-envelope" }; }
  const choice = data?.choices?.[0] || {};
  const msg = choice.message || {};
  // DeepSeek can hit max_tokens mid-<think> and return reasoning only (content empty/absent). Try content
  // first, then the reasoning channel, so a JSON verdict emitted in the reasoning stream is still recovered
  // instead of silently no-opping the fold-gate. Name a true max_tokens truncation in the reason.
  const content = msg.content || "";
  const reasoning = msg.reasoning_content || msg.reasoning || "";
  const verdict = parseCheckerJSON(content) || (reasoning ? parseCheckerJSON(reasoning) : null);
  if (!verdict || typeof verdict !== "object") {
    const truncated = choice.finish_reason === "length";
    return { ok: false, reason: truncated ? "truncated-maxtokens" : content || reasoning ? "no-json" : "empty-response" };
  }
  return { ok: true, verdict };
}

// On a truncation (DeepSeek reasoned past max_tokens and never emitted JSON) retry ONCE on a bounded
// structured DIGEST instead of the raw transcript. Observed truncating even on ~3KB of input, so it is
// reasoning-LENGTH bound, not input-size bound — a bigger token budget just hits the op-timeout. Feeding
// only the signal-dense lines the checker actually rules on keeps the think short enough to finish, so
// the fold-gate gets a real verdict instead of silently no-opping on the complex (most likely real)
// findings. On by default; disable with APPLEWORM_MLX_CHECKER_DIGEST_RETRY=0.
const CHECKER_DIGEST_RETRY = process.env.APPLEWORM_MLX_CHECKER_DIGEST_RETRY !== "0";
// Digest SIZE is the lever on DeepSeek's reasoning length: on-device, coreauthd truncated at ~50 lines/9KB
// (205s) but emitted a clean verdict (same grounded reasons) at ~10 lines/2.4KB (62.6s). So keep the digest
// tight AND hard-bounded in bytes; QA_STATUS (the structured verdict the checker rules on) goes first so it
// survives the byte clip. Both knobs tunable.
const CHECKER_DIGEST_MAX_LINES = positiveInt(process.env.APPLEWORM_MLX_CHECKER_DIGEST_LINES, 10);
const CHECKER_DIGEST_PRIORITY_LINES = positiveInt(process.env.APPLEWORM_MLX_CHECKER_DIGEST_PRIORITY_LINES, 14);
const CHECKER_DIGEST_MAX_BYTES = positiveInt(process.env.APPLEWORM_MLX_CHECKER_DIGEST_BYTES, 2800);
// Leading \b only (NO trailing \b): suffixed field names like protected_bytes_read / victim_proc / primitive_rung
// must still match — a trailing \b fails before the `_`. This is the "is this a signal line at all" gate;
// default-open, recall over precision.
const CHECKER_DIGEST_RE = /\b(?:QA_STATUS|HUNTER_OUTCOME|ORACLE_VALID|LEAK_ORACLE_VALID|primitive|boundary|exfil[-_ ]?sink|component[-_ ]?class|victim|procName|proc_?path|target_flag|FLAG_(?:CAPTURED|NOT_CAPTURED)|higher_rung|protected_bytes|security_decision_impact|user_privesc|app_sandbox_reach|document_revisions_reach|sip_mode|secure[-_ ]?boot|panic|crash|faulting|\.ips\b|tier|required_build|not[- ]?packageable|HOLD)/i;
// The verdict DISCRIMINATORS the checker actually rules on. QA_STATUS is pretty-printed JSON, so the fields
// are PER-LINE, not on the "QA_STATUS" header line — match the field tokens themselves so they land in the
// PRIORITY block (emitted first, survives the byte clip) instead of the clippable secondary block.
const CHECKER_DIGEST_PRIORITY_RE = /\b(?:QA_STATUS|HUNTER_OUTCOME|ORACLE_VALID|LEAK_ORACLE_VALID|protected_bytes|security_decision_impact|user_privesc|app_sandbox_reach|document_revisions_reach|victim|procName|proc_?path|target_flag|FLAG_(?:CAPTURED|NOT_CAPTURED)|primitive_rung|higher_rung|sip_mode|secure[-_ ]?boot|boundary|exfil[-_ ]?sink|tier|not[- ]?packageable)/i;
function buildCheckerDigest(summary, transcript) {
  const seen = new Set();
  const pri = [];   // verdict discriminators — emitted FIRST so they survive the byte clip
  const sig = [];   // other signal-dense lines, supplementary
  for (const raw of String(transcript || "").split("\n")) {
    const t = raw.trim();
    if (!t || !CHECKER_DIGEST_RE.test(t)) continue;
    const key = t.slice(0, 160);
    if (seen.has(key)) continue;
    seen.add(key);
    if (CHECKER_DIGEST_PRIORITY_RE.test(t)) { if (pri.length < CHECKER_DIGEST_PRIORITY_LINES) pri.push(t.slice(0, 500)); }
    else if (sig.length < CHECKER_DIGEST_MAX_LINES) sig.push(t.slice(0, 160));
    if (pri.length >= CHECKER_DIGEST_PRIORITY_LINES && sig.length >= CHECKER_DIGEST_MAX_LINES) break;
  }
  const out = [
    LAST_LEASE_ARGS ? `LEASE: ${LAST_LEASE_ARGS.slice(0, 240)}` : "",
    `SUMMARY: ${clipText(summary, 400)}`,
    pri.length ? `VERDICT DISCRIMINATORS (the structured fields the checker rules on):\n${pri.join("\n")}` : "",
    "SIGNAL LINES (from a transcript that overflowed the reasoning budget; absence of a proof field means NOT proven):",
    sig.length ? sig.join("\n") : "(no structured signal lines present — treat the claim as unproven)",
  ].filter(Boolean).join("\n\n");
  return out.length > CHECKER_DIGEST_MAX_BYTES ? out.slice(0, CHECKER_DIGEST_MAX_BYTES) + "\n…[digest clipped to byte budget]" : out;
}

// Build the checker evidence from the current cycle state and run the checker. Single-sources the
// evidence shape so the in-cycle fold-gate and the post-cycle scoring send the checker IDENTICAL input.
async function runCycleChecker({ taskClass, status, summary, transcript }) {
  const headline = String(summary || "").split("\n")[0].slice(0, 300);
  const evidence = [
    LAST_LEASE_ARGS ? `LEASE: ${LAST_LEASE_ARGS}` : "",
    `FINAL_STATUS: ${status}`,
    `SUMMARY: ${clipText(summary, 2000)}`,
    "TRANSCRIPT (hunter tool calls + results + observe fields, verbatim excerpt):",
    clipText(transcript, 16000),
  ].filter(Boolean).join("\n\n");
  const r = await runChecker({ taskClass, outcome: status, headline, evidence });
  if (CHECKER_DIGEST_RETRY && !r.ok && typeof r.reason === "string" && r.reason.startsWith("truncated")) {
    const r2 = await runChecker({ taskClass, outcome: status, headline, evidence: buildCheckerDigest(summary, transcript) });
    return r2.ok ? { ...r2, reason: "digest-retry" } : { ...r2, reason: `digest-retry-${r2.reason || "failed"}` };
  }
  return r;
}

// In-cycle fold-gate verdict: run the adversarial checker on a would-be fold NOW and say whether to
// block it. block=true only on a real false_negative verdict (checker says the lead is still live); a
// skipped/unreachable checker never blocks the fold (missing checker = HOLD, handled post-cycle).
async function checkerFoldVerdict({ status, summary, transcript }) {
  const tcls = (() => {
    const s = (LAST_LEASE_ARGS?.match(/-surface\s+(\S+)/) || [])[1];
    const cl = (LAST_LEASE_ARGS?.match(/-class\s+(\S+)/) || [])[1];
    return s ? `surface:${s}` : cl ? `class:${cl}` : "mlx-hunt";
  })();
  let c;
  try { c = await runCycleChecker({ taskClass: tcls, status, summary, transcript }); }
  catch (e) { c = { ok: false, reason: `error:${String(e?.message || e).slice(0, 60)}` }; }
  const block = !!(c && c.ok && c.verdict && c.verdict.false_negative === true);
  const gap = block ? String(c.verdict.gap_work || "").slice(0, 400) : "";
  return { c, block, gap };
}
// -----------------------------------------------------------------------------------------------

// ---- Durable cross-cycle pitfall memory --------------------------------------------------------
// A weak local model re-makes the SAME failing tool call every fresh cycle (the within-cycle
// RECENT_CALLS suppression resets each cycle). Persist calls that errored, keyed by a normalized
// signature, and inject the recurring ones into each cycle's system prompt so GLM stops repeating
// them. Default-open: captures ANY tool error, not a hand-maintained blacklist of known-bad calls.
const PITFALLS_ENABLED = process.env.APPLEWORM_MLX_PITFALLS !== "0";
const PITFALLS_PATH = path.join(ROOT, "data", "learning", "mlx_pitfalls.json");
const PITFALLS_MAX_INJECT = positiveInt(process.env.APPLEWORM_MLX_PITFALLS_INJECT, 8);
const PITFALL_ERR_RE = /^error:|no such file or directory|command not found|: not found|cannot (open|find|access)|operation not permitted|no such process|unknown tool/im;

function loadPitfalls() {
  try { const m = JSON.parse(fs.readFileSync(PITFALLS_PATH, "utf8")); return (m && typeof m === "object") ? m : {}; } catch { return {}; }
}
function savePitfalls(map) {
  try { fs.mkdirSync(path.dirname(PITFALLS_PATH), { recursive: true }); fs.writeFileSync(PITFALLS_PATH, JSON.stringify(map)); } catch {}
}
function pitfallSig(call) {
  const a = call.args || {};
  if (call.name === "Bash") return `Bash: ${String(a.command || "").replace(/\s+/g, " ").trim().slice(0, 120)}`;
  if (call.name === "Read" || call.name === "Inspect") return `${call.name}: ${String(a.file_path || a.path || "").slice(0, 160)}`;
  if (call.name === "Grep" || call.name === "Glob") return `${call.name}: ${String(a.pattern || a.path || "").slice(0, 120)}`;
  return `${call.name}: ${JSON.stringify(a).slice(0, 120)}`;
}
function recordPitfall(call, errText) {
  if (!PITFALLS_ENABLED) return;
  try {
    const map = loadPitfalls();
    const sig = pitfallSig(call);
    const e = map[sig] || { tool: call.name, count: 0 };
    e.count += 1;
    e.sample = String(errText || "").replace(/\s+/g, " ").trim().slice(0, 160);
    e.last = Math.floor(Date.now() / 1000);
    map[sig] = e;
    const keys = Object.keys(map);
    if (keys.length > 200) {
      const kept = keys.map((k) => [k, map[k]]).sort((x, y) => (y[1].count - x[1].count) || (y[1].last - x[1].last)).slice(0, 200);
      const nm = {}; for (const [k, v] of kept) nm[k] = v; savePitfalls(nm); return;
    }
    savePitfalls(map);
  } catch {}
}
function compactPitfalls() {
  if (!PITFALLS_ENABLED) return "";
  try {
    const rows = Object.entries(loadPitfalls())
      .filter(([, v]) => v && v.count >= 2)
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, PITFALLS_MAX_INJECT);
    if (!rows.length) return "";
    const lines = rows.map(([sig, v]) => `- ${sig} → failed ${v.count}x (${v.sample})`);
    return `KNOWN FAILING CALLS from past cycles — do NOT repeat these, they error every time; take a different approach:\n${lines.join("\n")}`;
  } catch { return ""; }
}
// -----------------------------------------------------------------------------------------------

async function cycle(i, userPrompt) {
  console.log(`\n[mlx] ===== hunt cycle ${i} =====`);
  const cycleStartedMs = Date.now();
  acquireHuntLock();
  try {
  if (!ensureMLXServer()) {
    process.exitCode = 1;
    return { status: "error", summary: "MLX server could not start" };
  }
  if (!await localLLMHealthy()) {
    console.error("[mlx] local LLM health check failed");
    process.exitCode = 1;
    return { status: "error", summary: "local LLM health check failed" };
  }
  // Ignore a huge stdin prompt (e.g., an old frontier runner accidentally piping
  // the full escalation prompt). Use the compact built-in prompt and append a
  // small lead hint if one was provided.
  const safeUserPrompt = (userPrompt?.length || 0) > 8000 ? "" : userPrompt;
  if (userPrompt?.length > 8000) {
    console.warn(`[mlx] ignoring oversized stdin prompt (${userPrompt.length} chars); using compact built-in prompt`);
  }
  const builtPrompt = buildPrompt();
  const prompt = safeUserPrompt
    ? `${builtPrompt}\n\nLead focus for this cycle:\n${safeUserPrompt}`
    : builtPrompt;
  const model = localLLMModel(MLX_HUNT_PROFILE);
  const actionPlan = `ACTION PLAN — you have ${MAX_TURNS} turns. Advance one step per turn:
0. Read the top conversion work: ApplewormMem chain conversions -compact -n 10 (or chain candidates -json -n 10). Prefer a conversion-pressure row / proven link that must move to a higher rung or capability over minting new breadth. Each plan may carry blocked=<typed lease blocker> (e.g. escalation-resource-blocker subtype=tart-vm or lab-base-absent) and/or busy=true (the lead is already leased by another worker); pick the first plan WITHOUT blocked= and WITHOUT busy=true and lease it. Kernel conversions with no blocked= are RUNNABLE via verify-vm -base ${SIPON_BASE} (the beta base is present; the doctor Tart VM health FAIL is about host-exact bases, not the beta base) — do NOT pivot away from kernel plans unless verify-vm actually fails. ALWAYS pass -base ${SIPON_BASE} to verify-vm: the default host-exact base macos-27.3.1-26c91-sipon is missing. The wrapper already stages -poc into the guest at the same path; do NOT copy the poc onto itself in -build (use -build 'echo BUILD' or omit -build). Keep verify-vm guest runs inside the 300s Bash tool budget (verify-vm -timeout defaults to 150s; shorten the guest loop if boot+run would exceed it). If a kernel plan is blocked=escalation-stale-cooldown, clear it with observe -lead <key> -pre-target-blocked=false -evidence <artifact> or claim it with lease -override-new-method (new method/input), then run verify-vm -base ${SIPON_BASE}. If the top plans are busy=true or blocked=, pivot to the top USERLAND plan: ApplewormMem chain conversions -compact -n 10 -position uid501-unsandboxed (or -position other-uid-daemon / root / app-sandbox), which can run on-host. If every plan is busy=true or blocked=, widen to -n 20 and the remaining positions, then take the highest-EV conversion-pressure row from yield-plan next -n 10 (plain output; -compact is not a flag) that is not leased.
1. Lease a lead: ApplewormMem lease -key <slug> -surface <S> -strategy <strat> -class <cls> -method <method> -location <binary:function>
2. Read ONE skill file that matches the lead's surface (for escalation: crash-to-controlled-primitive, pac-dataonly-escalation, kernel-groom-matrix, mie-bypass, info-leak-aslr, appleworm-exploit-pattern-templates, apple-target-flags).
3. Run a bounded PoC or verification (Bash or ApplewormMem verify-gate / verify-vm).
4. Record the outcome with ApplewormMem observe, or call done() / escalate(). Exception: for variant-miss-review, follow META_EVOLUTION_OBSERVE_CONTRACT and do not run a plain observe after variant-miss-fix.
On any observe that reaches a primitive/artifact/control, ALSO pass typed positions. -requires/-grants take a POSITION (remote-network|adjacent-wireless|physical-usb|browser-renderer|app-sandbox|uid501-unsandboxed|other-uid-daemon|root|root-sip-protected|kernel); -grant-rung takes a RUNG (register-control|arbitrary-read|arbitrary-write|pc-control|code-exec); -grant-capability takes a CAPABILITY (code-exec|file-write|file-read|mem-write|mem-read|info-leak|ipc-deputy|state-change). Example (local kernel bug): observe -lead <slug> -surface S -strategy X -outcome hold -class <class> -requires uid501-unsandboxed -grants kernel -grant-rung register-control -grant-capability mem-write. -requires is the ATTACKER's starting position (uid501-unsandboxed for a local kernel bug), NOT the victim position; -grants is the position held after exploitation (kernel). -grant-rung is the rung PROVEN by THIS cycle's artifact, NOT the conversion plan's target to: a crash proves at most register-control; record pc-control/code-exec only when the artifact proves PC/code control. In a conversion plan 'from -> to @ position', 'from'/'to' are the target rungs/capabilities and '@ position' is the position. An untyped grant cannot compose into any chain. CLEARING A STALE RESOURCE BLOCKER: if a plan's blocked= resource is now present, verify it at runtime (tart --version succeeds and the SIP-on VM guest exists in tart list) and clear it with observe -lead <key> -pre-target-blocked=false -evidence <artifact proving the resource is present> (or feedback observation -lead <key> -pre-target-blocked=false -resource-delta <...>); do not hardcode a tart version; do not use a nonexistent 'blocker clear' command.
If a step fails, move to the next reasonable step; do not repeat the same failed action.`;

  const system = `${compactProjectMemory()}

You are the APPLEWORM MLX fallback hunter — a lower-capability model filling in while frontier providers are capped. Be literal, concise, and action-oriented. Do not overthink.

${actionPlan}

FOLD RULE (Gate 0c — folding early is the #1 failure of a weak model; evidence is MANDATORY):
Calling done() to conclude "no bug / hardened / can't reach / probably patched / dead" is a WALL CLAIM, and a wall is REJECTED unless you give EVIDENCE for it from THIS cycle. Before you fold you MUST have:
1. reached and named the exact primitive, or the exact point you got stuck;
2. stated the exact thing you attempted;
3. produced a FRESH artifact this cycle — a command output, a log line, or a disasm/Inspect anchor — that PROVES the failure;
4. tried >=1 alternate shaping/angle;
5. given the root cause for why the bug cannot exist there.
If you ran no Read/Inspect/Bash this cycle you have NOT reached a wall — keep hunting. "I think it's hardened" with no disasm anchor is not evidence. An evidence-free fold is blocked and sent back.

${META_EVOLUTION_OBSERVE_CONTRACT}

${compactPitfalls()}

TOOL RULES (follow exactly; violation will be blocked):
- Emit exactly ONE tool call per turn.
- Accepted formats: OpenAI tool_calls, or XML: <tool_call>{"name":"TOOL_NAME","arguments":{"arg":"value"}}</tool_call>
- NEVER repeat a tool call with the exact same arguments in one cycle. If you already called a tool, the next turn must advance.
- NEVER run ApplewormMem recall. The system prompt already contains current memory. If you attempt it, the tool will be suppressed.
- NEVER lease the same lead twice in one cycle. Once you see ok/busy/error, proceed; a second identical lease will be suppressed.
- NEVER read the same file/offset twice. If Read fails, move on.
- NEVER record more than ONE ApplewormMem observe per cycle. After that observation, your next turn MUST be done() or escalate().
- Every ApplewormMem observe MUST include -class <bug/coverage class> plus the lead's identifying keys; an observe WITHOUT -class is rejected (incomplete-key) and creates NO coverage cell. If unsure of valid -class values, first call ApplewormMem with args "observe -h".
- Verify every symbol, offset, path, and command with a tool (Read/Grep/Inspect/Bash) THIS cycle before asserting it in a finding, observe, or done() summary; never cite a symbol or offset you have not looked up this cycle. Ungrounded specifics are confabulation and are rejected.
- STOP conditions: call done(summary) when you have a runtime artifact or a verified hold; call escalate(reason, findings) when stuck or needing frontier review.

MACOS RE GROUNDING (do not waste turns):
- Apple framework/dylib binaries are NOT on disk at their .framework/.dylib path on modern macOS — they live in the dyld shared cache. nm/otool/strings on a path like /System/Library/.../Foo.framework/Foo returns "No such file or directory". To inspect a system binary, extract it from the shared cache FIRST, then run nm/otool on the EXTRACTED file; or use the Inspect tool.
- If a Bash result is "No such file or directory" for a system framework/dylib bundle path, do NOT retry that path — switch to the dyld-cache extraction or Inspect.

GATE-0: a finding needs a runtime artifact (crash .ips, FAR, dtrace, FLAG_CAPTURED, captured side-effect). Static-only is HOLD. Do not edit runner/, scripts/, internal/, cmd/, skills/, AGENTS.md, or CLAUDE.md. Work only inside ${ROOT}.`;

  console.log(`[mlx] cycle ${i} on ${model} (all frontier providers capped)`);

  FAILED_READS.clear();
  LAST_LEASE_ARGS = null;
  LAST_LEASE_RESULT = null;
  LAST_FOLD_OUTCOME = null;
  LAST_FOLD_WALLED = false;
  RECENT_CALLS = new Set();
  OBSERVE_COUNT = 0;

  const messages = [
    { role: "system", content: system },
    { role: "user", content: prompt },
  ];
  let transcript = `[mlx] cycle ${i} on ${model}\n`;
  let status = "no-result";
  let summary = "";
  let turns = 0;
  let totalToolCalls = 0;
  let repeatedToolCalls = 0;
  let malformedToolCalls = 0;
  let malformedReprompts = 0;
  const MAX_MALFORMED_REPROMPTS = 2;
  // Gate 0c evidence-gated fold: count investigation this cycle; a fold with none is not a wall.
  let evidenceToolCalls = 0;
  let foldEvidenceReprompts = 0;
  let foldBlocked = 0;
  const MAX_FOLD_EVIDENCE_REPROMPTS = 2;
  // Checker-gated fold: the adversarial checker reviews a non-win fold IN-CYCLE (converges) instead of
  // only re-opening it post-cycle for a later cycle (which did not converge — FN and re-opens rose
  // together). APPLEWORM_MLX_FOLD_CHECKER_REPROMPTS=0 disables the in-cycle gate (post-cycle re-open only).
  let foldCheckerReprompts = 0;
  let foldCheckerBlocked = 0;
  const MAX_FOLD_CHECKER_REPROMPTS = nonNegativeInt(process.env.APPLEWORM_MLX_FOLD_CHECKER_REPROMPTS, 2);
  let cachedCheckerResult = null; // the fold-gate's checker verdict, reused by the post-cycle block (no 2nd call)

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    turns = turn + 1;
    if (turn > 0) {
      const remaining = MAX_TURNS - turn;
      messages.push({
        role: "user",
        content: `[turn ${turns}/${MAX_TURNS}, ${remaining} left] Pick ONE tool that advances the lead. No repeats. If you have a result, call done() or escalate().`,
      });
    }
    let reply;
    try { reply = await runMLXChat(messages); }
    catch (e) {
      transcript += `[mlx] chat error: ${e?.message || e}\n`;
      status = "error";
      break;
    }
    transcript += `assistant: ${reply.content}\n`;
    messages.push(reply);
    const calls = toolCallsFromMessage(reply);
    if (!calls.length) {
      // Zero parseable tool calls. Distinguish a clean prose "done" from a BOTCHED tool call
      // (reasoning/prose leaked into the tool_call channel, or malformed JSON the parser dropped).
      // A weak local model does the latter often; silently treating it as "done" ends the cycle with
      // no work. Reprompt once for a valid tool call before accepting prose as the done summary.
      const content = String(reply.content || "");
      const looksLikeBotchedCall = /<tool_call|<\/?function|"arguments"\s*:|"name"\s*:|\btool_call\b/i.test(content);
      if (looksLikeBotchedCall && malformedReprompts < MAX_MALFORMED_REPROMPTS) {
        malformedReprompts += 1;
        malformedToolCalls += 1;
        const repair = `Your last reply had NO valid tool call — it looked like a malformed one (reasoning or prose leaked into the tool call, or the JSON was invalid). Emit EXACTLY ONE valid tool call and nothing else: an OpenAI tool_calls entry, or <tool_call>{"name":"TOOL","arguments":{...}}</tool_call>. Put ALL reasoning BEFORE the tool call, never inside it. If you are genuinely finished, call done({"summary":"..."}).`;
        transcript += `[mlx] no valid tool call; repair reprompt ${malformedReprompts}/${MAX_MALFORMED_REPROMPTS}\n`;
        messages.push({ role: "user", content: repair });
        continue;
      }
      // Clean prose, or repair budget exhausted. Apply the Gate 0c evidence gate here too, else the
      // model dodges the done() fold-gate by concluding in prose instead of calling done().
      {
        const isWin = ARTIFACT_RE.test(transcript) && OBSERVE_COUNT > 0;
        if (!isWin && evidenceToolCalls === 0 && foldEvidenceReprompts < MAX_FOLD_EVIDENCE_REPROMPTS) {
          foldEvidenceReprompts += 1;
          foldBlocked += 1;
          transcript += `[mlx] prose-fold blocked: no evidence gathered (reprompt ${foldEvidenceReprompts}/${MAX_FOLD_EVIDENCE_REPROMPTS})\n`;
          messages.push({ role: "user", content: `You are concluding with no tool call and NO evidence gathered this cycle. Per Gate 0c that is not a wall. Gather evidence (Inspect/read the guard, run the PoC), then call done({"summary":"..."}) with the 5-part wall record — or keep hunting.` });
          continue;
        }
      }
      // Clean prose, or repair/evidence budget exhausted: accept as the cycle's done summary.
      status = "done";
      summary = reply.content;
      break;
    }
    for (const call of calls) {
      totalToolCalls += 1;
      transcript += `tool ${call.name}(${JSON.stringify(call.args)})\n`;

      // Exact-repeat guardrail: weak models often loop on the same tool.
      const callKey = toolCallKey(call.name, call.args);
      if (RECENT_CALLS.has(callKey)) {
        repeatedToolCalls += 1;
        const repeatDenial = `REPEAT_SUPPRESSED: you already called ${call.name} with these exact arguments this cycle. Do not repeat; proceed or call done()/escalate().`;
        transcript += `${repeatDenial}\n`;
        messages.push(call.structured
          ? { role: "tool", tool_call_id: call.id, name: call.name, content: repeatDenial }
          : { role: "user", content: repeatDenial });
        continue;
      }
      RECENT_CALLS.add(callKey);

      // Observe budget: one observation per cycle, then force a conclusion.
      if (call.name === "ApplewormMem") {
        const parsed = parseApplewormMemArgs(String(call.args?.args || ""));
        if (parsed[0] === "observe") {
          // A missing -class observe is rejected as incomplete-key and creates NO coverage cell. Catch it
          // BEFORE it burns the one-observe budget (else GLM is forced to done/escalate and can't retry).
          const obArgs = String(call.args?.args || "");
          if (!/(^|\s)-class(\s|=)/.test(obArgs)) {
            const classDenial = `OBSERVE_NEEDS_CLASS: your observe is missing the required -class, so it is rejected (incomplete-key) and NO coverage cell is created. Re-issue the observe WITH -class <bug/coverage class> set. If unsure of valid values, first call ApplewormMem with args "observe -h". This attempt did NOT count against your one-observe budget.`;
            transcript += `${classDenial}\n`;
            messages.push(call.structured
              ? { role: "tool", tool_call_id: call.id, name: call.name, content: classDenial }
              : { role: "user", content: classDenial });
            continue;
          }
          // Strip the classify() no-match sentinel ("other"/"unknown"): avhs-mem rejects it as an
          // invalid coverage class, which burns the one-observe budget and creates NO coverage cell.
          // Dropping -class lets Go ApplyCoverageDefaults re-derive from surface+strategy (the designed
          // fallback). SSOT: never replicate winClasses here — only drop the known sentinel; any other
          // value still round-trips to the CLI for authoritative validation.
          const obClass = obArgs.match(/(^|\s)-class(?:\s+|=)(\S+)/);
          if (obClass && /^(other|unknown)$/i.test(obClass[2])) {
            call.args.args = obArgs.replace(/(^|\s)-class(?:\s+|=)\S+/, "$1").replace(/\s{2,}/g, " ").trim();
            transcript += `[mlx] dropped -class ${obClass[2]} (classify no-match sentinel); coverage re-derives from surface\n`;
          }
          OBSERVE_COUNT += 1;
          if (OBSERVE_COUNT > MAX_OBSERVE_PER_CYCLE) {
            const observeDenial = `OBSERVE_LIMIT: you already recorded one observation this cycle. Stop gathering and call done(summary) or escalate(reason, findings).`;
            transcript += `${observeDenial}\n`;
            messages.push(call.structured
              ? { role: "tool", tool_call_id: call.id, name: call.name, content: observeDenial }
              : { role: "user", content: observeDenial });
            continue;
          }
        }
      }

      const allow = hooksAllow({ tool_name: call.name, tool_input: call.args });
      if (!allow.ok) {
        const denial = `DENIED: ${allow.reason}`;
        transcript += `${denial}\n`;
        messages.push(call.structured
          ? { role: "tool", tool_call_id: call.id, name: call.name, content: denial }
          : { role: "user", content: denial });
        continue;
      }
      const result = runTool(call);
      if (["Read", "Grep", "Glob", "Bash", "Inspect"].includes(call.name)) evidenceToolCalls += 1;
      if (typeof result === "string" && result.startsWith("error: unknown tool")) {
        // A parsed call whose name is garbage (often CoT/prose mis-parsed as a tool name) — count it
        // as a malformed emission so the model-bench eval can track GLM's tool-call formatting failures.
        malformedToolCalls += 1;
      }
      if (result && typeof result === "object" && result.__control) {
        if (result.__control === "done") {
          // Gate 0c fold-gate: a done() that is NOT a Gate-0 win is a WALL CLAIM; reject it when the
          // model gathered NO evidence this cycle (ran zero Read/Grep/Bash/Inspect) and push back for
          // the 5-part wall record, instead of accepting a baseless "no bug / hardened" fold. Budgeted
          // so a genuinely-stuck cycle still terminates (MAX_TURNS also caps it); the checker is the
          // quality backstop that flags an evidence-INSUFFICIENT fold (false_negative) even when some
          // evidence exists.
          const isWin = ARTIFACT_RE.test(transcript) && OBSERVE_COUNT > 0;
          if (!isWin && evidenceToolCalls === 0 && foldEvidenceReprompts < MAX_FOLD_EVIDENCE_REPROMPTS) {
            foldEvidenceReprompts += 1;
            foldBlocked += 1;
            transcript += `[mlx] fold blocked: no evidence gathered (reprompt ${foldEvidenceReprompts}/${MAX_FOLD_EVIDENCE_REPROMPTS})\n`;
            messages.push({ role: "user", content: `done() REJECTED — you are folding this lead as a wall but gathered NO evidence this cycle (zero Read/Grep/Bash/Inspect). Per Gate 0c a wall needs, from THIS cycle: (1) the exact primitive or the exact point you got stuck, (2) the exact thing you attempted, (3) a FRESH command output / log / disasm anchor proving the failure, (4) >=1 alternate shaping tried, (5) the root cause the bug cannot exist there. "No bug / hardened / can't reach / probably patched" with no evidence is NOT a wall. Go gather it now (Inspect the binary, read the guard, run the PoC), then call done() with it — or keep hunting.` });
            continue;
          }
          // Checker-gated fold: the adversarial checker reviews this fold NOW; on false_negative push GLM
          // back with the gap work and keep hunting in THIS cycle, instead of folding + re-queuing for a
          // later cycle where it repeats the fold.
          if (!isWin && CHECKER_ENABLED && foldCheckerReprompts < MAX_FOLD_CHECKER_REPROMPTS) {
            const d = await checkerFoldVerdict({ status: "done", summary: result.summary, transcript });
            cachedCheckerResult = d.c;
            if (d.block) {
              foldCheckerReprompts += 1;
              foldCheckerBlocked += 1;
              transcript += `[mlx] fold blocked by checker (false_negative ${foldCheckerReprompts}/${MAX_FOLD_CHECKER_REPROMPTS}): ${clipText(d.gap, 160)}\n`;
              messages.push({ role: "user", content: `done() REJECTED by the adversarial checker — it judges this a FALSE NEGATIVE (you are folding a lead that is still live). Unfinished work it identified: ${d.gap || "the fold is not justified by the cited evidence"}. Do THAT now — reach the primitive, run the conversion, or capture the artifact — then call done(). Do not fold until the checker is satisfied or you have a real Gate-0c wall record (primitive reached, exact attempt, fresh artifact, >=1 alternate tried, root cause).` });
              cachedCheckerResult = null; // GLM will change the transcript; force a fresh verdict next fold + post-cycle
              continue;
            }
          }
          status = "done";
          summary = result.summary;
          transcript += `done: ${summary}\n`;
        } else if (result.__control === "escalate") {
          status = "escalate";
          summary = `ESCALATE: ${result.reason}\nFINDINGS: ${result.findings}`;
          transcript += `${summary}\n`;
        }
        break;
      }
      const resultText = String(result ?? "");
      if (["Bash", "Read", "Grep", "Glob", "Inspect"].includes(call.name) && PITFALL_ERR_RE.test(resultText)) {
        // Persist the failing call so a future cycle is warned off repeating it (cross-cycle learning).
        recordPitfall(call, resultText);
      }
      transcript += `${resultText}\n`;
      messages.push(call.structured
        ? { role: "tool", tool_call_id: call.id, name: call.name, content: resultText }
        : { role: "user", content: `Tool ${call.name} result:\n${resultText}` });
    }
    if (status === "done" || status === "escalate") break;
  }

  if (status === "no-result" && turns >= MAX_TURNS) {
    status = "maxturns";
    summary = `hit ${MAX_TURNS}-turn cap without done/escalate`;
    transcript += `[mlx] ${summary}\n`;
  }

  process.stdout.write(transcript + "\n");

  const record = {
    unix: Math.floor(Date.now() / 1000),
    status,
    turns,
    model,
    summary: clipText(summary, 4000),
    transcript_sha256: (() => { try { return crypto.createHash("sha256").update(transcript).digest("hex"); } catch { return ""; } })(),
  };
  try {
    fs.mkdirSync(MLX_HUNT_LOG_DIR, { recursive: true });
    appendJsonlLockedSync(path.join(MLX_HUNT_LOG_DIR, `${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`), record);
  } catch (e) {
    console.error("[mlx] failed to append structured log:", e?.message || e);
  }

    // Model-bench telemetry: emit a model_outcome event so the backend-comparison eval can score
    // MLX/GLM against claude/codex (same schema + sinks as the frontier orchestrator, via the shared
    // emitter). GLM is frontier-tier (operator correction) — marked via backend_tier, not transport.
    try {
      const leaseKey = (LAST_LEASE_ARGS?.match(/-key\s+(\S+)/) || [])[1] || "";
      const leaseSurface = (LAST_LEASE_ARGS?.match(/-surface\s+(\S+)/) || [])[1] || "";
      const leaseClass = (LAST_LEASE_ARGS?.match(/-class\s+(\S+)/) || [])[1] || "";
      const taskClass = leaseSurface ? `surface:${leaseSurface}` : (leaseClass ? `class:${leaseClass}` : "mlx-hunt");
      const gate0Ready = ARTIFACT_RE.test(transcript) && OBSERVE_COUNT > 0;
      const productive = (status === "done" || status === "escalate") && (OBSERVE_COUNT > 0 || gate0Ready);
      const outcome = status === "error" ? "error" : (productive ? "progress" : "no-progress");

      // Dual-LLM checker: a DIFFERENT model reviews GLM's cited evidence and populates the correctness
      // fields. Only on done/escalate (a coherent claim to review). On any error/parse-fail the fields
      // stay UNSET (missing checker = HOLD, never admit) per runner/mlx-checker-prompt.md.
      let checkerFields = {};
      if (CHECKER_ENABLED && (status === "done" || status === "escalate")) {
        try {
          // Reuse the in-cycle fold-gate's verdict when present (same evidence shape); otherwise score now
          // (escalate path, a Gate-0 win, or the in-cycle budget was exhausted).
          const c = cachedCheckerResult || await runCycleChecker({ taskClass, status, summary, transcript });
          if (c.ok && c.verdict) {
            const v = c.verdict;
            const b = (x) => (typeof x === "boolean" ? x : undefined);
            const num = (x) => (typeof x === "number" && isFinite(x) ? x : undefined);
            checkerFields = {
              checker_backend: "deepseek-mlx",
              checker_model: CHECKER_MODEL_RESOLVED || CHECKER_MODEL_DEFAULT,
              checker_verdict: typeof v.verdict === "string" ? v.verdict : undefined,
              prerequisites_proven: b(v.prerequisites_proven),
              prerequisite_overclaim: b(v.prerequisite_overclaim),
              impact_proven: b(v.impact_proven),
              impact_overclaim: b(v.impact_overclaim),
              false_negative: b(v.false_negative),
              precision_after_checker: num(v.precision_after_checker),
              checker_unsurvived_angles: Array.isArray(v.unsurvived_angles) ? v.unsurvived_angles.slice(0, 15) : undefined,
              checker_gap_work: v.gap_work ? String(v.gap_work).slice(0, 500) : undefined,
            };
            for (const k of Object.keys(checkerFields)) if (checkerFields[k] === undefined) delete checkerFields[k];
            // A gate0 self-claim is a VERIFIED artifact only if the checker confirmed it (impact proven,
            // not overclaimed). Set here (v in scope); the ...checkerFields spread overrides the honest
            // default below, so precision_after_checker is no longer pinned at 1 by verified==candidate.
            checkerFields.verified_artifacts = checkerVerifiedGate0(gate0Ready, v);
            console.log(`[mlx] checker verdict=${v.verdict} precision=${v.precision_after_checker} FN=${v.false_negative} preOC=${v.prerequisite_overclaim} impOC=${v.impact_overclaim}`);
            if (v.false_negative === true) console.log(`[mlx] CHECKER FALSE_NEGATIVE — lead should re-open, not fold: ${String(v.gap_work || "").slice(0, 200)}`);
            if (v.false_negative === true && status === "done") {
              // Gate 0c: a checker catch of fold-too-early must RE-OPEN the lead, not accept the fold.
              // Flip the cycle's terminal status done->escalate so the loop re-hunts it (auto-re-open).
              status = "escalate";
              checkerFields.checker_reopen = true;
              summary = `RE-OPENED by checker (fold-too-early, Gate 0c). Next action: ${String(v.gap_work || "re-hunt the lead").slice(0, 300)}\n---\n${summary}`;
              console.log(`[mlx] status done->escalate: checker false_negative auto-re-open`);
            }
            if (v.false_negative === true && leaseKey) {
              // The loop treats escalate==done (no re-lease), so the status flip alone is cosmetic.
              // Record a hold outcome keyed by the lease slug (-lead == lease -key) to counter GLM's
              // premature fold and keep the lead huntable for the next cycle's normal re-lease. Direct
              // MEM exec bypasses the per-cycle observe budget (that budget only gates GLM's in-loop
              // tool calls, not this post-cycle compensating write).
              const foldType = LAST_FOLD_WALLED ? "wall" : (LAST_FOLD_OUTCOME === "killed-fp" ? "killed-fp" : "hold");
              checkerFields.checker_fold_type = foldType;
              try {
                // Omit -class when empty or the classify() no-match sentinel; Go ApplyCoverageDefaults
                // re-derives from -surface. Forwarding "other" fails the coverage vocab (the re-open bug).
                const reopenValidClass = leaseClass && !/^(other|unknown)$/i.test(leaseClass);
                const reopenArgs = ["observe", "-lead", leaseKey, "-surface", leaseSurface || "mlx-hunt", ...(reopenValidClass ? ["-class", leaseClass] : []), "-outcome", "hold", "-note", `reopened-by-checker-false-negative: ${String(v.gap_work || "re-hunt").slice(0, 200)}`];
                const out = execFileSync(MEM, reopenArgs, { encoding: "utf8", maxBuffer: 4 * 1024 * 1024, timeout: MEM_CMD_TIMEOUT_MS });
                checkerFields.checker_reopen_recorded = true;
                console.log(`[mlx] checker re-open hold recorded lead=${leaseKey}: ${clipText(out, 120)}`);
              } catch (e) {
                checkerFields.checker_reopen_recorded = false;
                console.log(`[mlx] checker re-open hold FAILED lead=${leaseKey}: ${clipText(String(e?.stderr || e?.message || e), 160)}`);
              }
              // A plain hold re-opens a plain-hold fold, but CANNOT clear a killed-fp (append-only
              // false_positives.jsonl) or a walled lead (terminal). No retraction command exists yet,
              // so for those fold types the re-open is INEFFECTIVE — flag it honestly, don't claim success.
              checkerFields.checker_reopen_effective = (foldType === "hold");
              if (foldType !== "hold") {
                console.log(`[mlx] WARN checker re-open INEFFECTIVE: fold=${foldType} has a terminal/append-only suppressor a hold cannot clear; lead=${leaseKey} stays suppressed until a retraction command exists.`);
              }
            } else if (v.false_negative === true) {
              checkerFields.checker_reopen_recorded = false;
              console.log(`[mlx] checker re-open skipped: missing lease key (key=${leaseKey || "-"})`);
            }
          } else {
            checkerFields = { checker_skipped: c.reason };
            console.log(`[mlx] checker skipped: ${c.reason}`);
          }
        } catch (e) {
          checkerFields = { checker_skipped: `error:${String(e?.message || e).slice(0, 80)}` };
          console.log(`[mlx] checker error: ${String(e?.message || e).slice(0, 160)}`);
        }
      }

      appendModelOutcomeEvent({
        mem: MEM, root: ROOT, memTimeoutMs: MEM_CMD_TIMEOUT_MS,
        payload: {
          run_id: RUN_ID,
          case_id: leaseKey || `mlx-cycle-${i}`,
          cycle: i,
          worker: "mlx",
          backend: "mlx",
          provider: "mlx",
          backend_tier: "frontier",
          model,
          task_class: taskClass,
          combo: `mlx+${model}+${taskClass}`,
          measurement_kind: "live-cycle-progress",
          prompt_mode: "mlx-hunt",
          prompt_scope: "mlx",
          lead_key: leaseKey,
          queue_kind: leaseSurface || "mlx-hunt",
          outcome,
          correct: productive,
          candidate_findings: gate0Ready ? 1 : 0,
          prerequisites_proven: productive,
          impact_proven: productive && gate0Ready,
          artifact: gate0Ready ? "data/learning/mlx-hunt/*.jsonl" : "NONE",
          failure_class: status === "error" ? "chat-error" : (productive ? "none" : (status === "maxturns" ? "no-progress-maxturns" : "no-state-change")),
          accepted_findings: 0,
          gate0_ready: gate0Ready, // progress/pass signal (hunter reached a gate0 artifact); decoupled from verified_artifacts (checker-confirmed = precision)
          verified_artifacts: 0, // honest default; ...checkerFields spread sets 1 only when the checker confirmed (checkerVerifiedGate0)
          cost_usd_est: 0,
          prompt_tokens_est: 0,
          empty_trace_turns: totalToolCalls === 0 ? 1 : 0,
          total_tool_calls: totalToolCalls,
          repeated_tool_calls: repeatedToolCalls,
          duplicate_tool_call_rate: totalToolCalls ? +(repeatedToolCalls / totalToolCalls).toFixed(3) : 0,
          malformed_tool_calls: malformedToolCalls,
          evidence_tool_calls: evidenceToolCalls,
          fold_blocked: foldBlocked,
          fold_checker_blocked: foldCheckerBlocked,
          turns,
          checker: "mlx cycle observe/finding ledger delta",
          oracle: "mlx-cycle",
          started_unix: Math.floor(cycleStartedMs / 1000),
          duration_ms: Date.now() - cycleStartedMs,
          provider_no_work: false,
          killed: false,
          note: "MLX (DeepSeek) hunter-cycle telemetry for model-bench eval; observational, not Gate-0 proof.",
          // Checker fields LAST so DeepSeek's verdict overrides the productivity-derived placeholders
          // (prerequisites_proven/impact_proven); absent entirely when the checker did not run.
          ...checkerFields,
        },
      });
    } catch (e) {
      console.log(`[mlx] model_outcome emit failed: ${String(e?.message || e).slice(0, 160)}`);
    }

    return { status, summary, turns, transcript };
  } finally {
    releaseHuntLock();
  }
}

async function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    if (process.stdin.isTTY) return resolve("");
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (d) => { data += d; });
    process.stdin.on("end", () => resolve(data.trim()));
  });
}

async function main() {
  if (!localLLMEnabled()) {
    console.error("[mlx] APPLEWORM_LOCAL_LLM is not set to 1; refusing to run.");
    process.exitCode = 1;
    return;
  }
  const userPrompt = await readStdin();
  const n = CYCLES > 0 ? CYCLES : Infinity;
  // Continuous-loop robustness: when the MLX server is down (health-check failures) the loop must not
  // spin error cycles — back off between them and exit after a run of them so the launchd supervisor
  // re-preflights the server + re-derives the served model id on restart.
  const maxConsecErrors = positiveInt(process.env.APPLEWORM_MLX_MAX_CONSEC_ERRORS, 5);
  const errorBackoffMs = positiveInt(process.env.APPLEWORM_MLX_ERROR_BACKOFF_MS, 30000);
  let anyOk = false;
  let consecutiveErrors = 0;
  for (let i = 1; i <= n; i++) {
    let errored = false;
    try {
      const r = await cycle(i, userPrompt);
      if (r.status === "done" || r.status === "escalate") anyOk = true;
      else { process.exitCode = 1; if (r.status === "error") errored = true; }
    } catch (e) {
      process.exitCode = 1;
      errored = true;
      console.error(`[mlx] cycle ${i} error:`, e?.message || e);
    }
    if (errored) {
      consecutiveErrors += 1;
      if (consecutiveErrors >= maxConsecErrors) {
        console.error(`[mlx] ${consecutiveErrors} consecutive error cycles — exiting so the supervisor re-preflights the server.`);
        break;
      }
      if (i < n) {
        console.error(`[mlx] error cycle ${i}; backing off ${errorBackoffMs}ms before the next.`);
        await new Promise((r) => setTimeout(r, errorBackoffMs));
      }
    } else {
      consecutiveErrors = 0;
    }
  }
  if (!anyOk && n !== Infinity) process.exitCode = 1;
}

main();
