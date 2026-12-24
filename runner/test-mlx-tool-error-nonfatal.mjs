// A thrown tool error in the MLX hunt loop must be returned to the model as a retryable tool-result,
// NOT propagate out of runTool and kill the whole cycle. Regression: resolveUnderRoot path-rejects
// (model scratch /tmp/conv.txt, reading a .sb profile) were cycle-fatal (+30s backoff), 8/155 errors.
// hunt-mlx.mjs runs top-level (not importable), so this is a source-level guard (repo pattern, cf.
// test-hunt-prompt-constraints.mjs).
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const src = fs.readFileSync(path.join(root, "runner", "hunt-mlx.mjs"), "utf8");

// 1. runTool must wrap its dispatch switch in a try/catch (so a handler throw cannot crash the cycle).
const rt = src.slice(src.indexOf("function runTool(call)"));
const body = rt.slice(0, rt.indexOf("\n}\n") + 2);
assert.ok(/\btry\s*\{/.test(body) && /\bcatch\s*\(/.test(body),
  "runTool must wrap its switch in try/catch so a thrown tool error is not cycle-fatal");
assert.ok(body.indexOf("try {") < body.indexOf("switch (name)"),
  "the try must enclose the dispatch switch");

// 2. the catch must RETURN an error string (which the exec loop sends back to the model as a
//    tool-result), not re-throw — and it must be `error:`-prefixed so it flows through the existing
//    pitfall/error handling (and is not miscounted as 'error: unknown tool').
const caught = body.slice(body.lastIndexOf("catch ("));
assert.ok(/return\s+`error: \$\{/.test(caught),
  "the catch must return an `error: ${...}` string (retryable tool-result), not re-throw");
assert.ok(!/\bthrow\b/.test(caught), "the catch must not re-throw");

// 3. the sandbox POLICY is unchanged: resolveUnderRoot still THROWS on an out-of-root path (we only
//    changed how the throw is HANDLED, never relaxed the guard).
const rur = src.slice(src.indexOf("function resolveUnderRoot("));
const rurBody = rur.slice(0, rur.indexOf("\n}\n") + 2);
assert.ok(/throw new Error\(`path '\$\{candidate\}' is outside the project root`\)/.test(rurBody),
  "resolveUnderRoot must still throw on an out-of-root path (the guard/policy is unchanged)");

console.log("ok - mlx tool-error non-fatal tests passed");
