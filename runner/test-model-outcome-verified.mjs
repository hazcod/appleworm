// Tests for checkerVerifiedGate0 + the MLX producer's verified_artifacts semantics.
// Regression: hunt-mlx set verified_artifacts = candidate_findings (gate0Ready?1:0), which pinned
// precision_after_checker at 1 (accepted=0) and inflated outcome.pass regardless of the checker's ruling.
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkerVerifiedGate0 } from "./model-outcome.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// 1. truth table: a gate0 self-claim is a VERIFIED artifact only when the checker CONFIRMED it.
assert.equal(checkerVerifiedGate0(true, { impact_proven: true }), 1, "confirmed impact -> verified");
assert.equal(checkerVerifiedGate0(true, { impact_proven: true, impact_overclaim: true }), 0, "impact overclaim -> not verified");
assert.equal(checkerVerifiedGate0(true, { impact_proven: true, prerequisite_overclaim: true }), 0, "prereq overclaim -> not verified");
assert.equal(checkerVerifiedGate0(true, { impact_proven: false }), 0, "impact not proven -> not verified");
assert.equal(checkerVerifiedGate0(true, {}), 0, "no checker judgment on impact -> not verified");
assert.equal(checkerVerifiedGate0(false, { impact_proven: true }), 0, "no gate0 self-claim -> not verified");
assert.equal(checkerVerifiedGate0(true, null), 0, "no verdict object -> not verified");
assert.equal(checkerVerifiedGate0(true, undefined), 0, "undefined verdict -> not verified");
// fail-closed on non-boolean / truthy overclaim values (a malformed checker must not pass as clean).
assert.equal(checkerVerifiedGate0(true, { impact_proven: true, impact_overclaim: "true" }), 0, "string-truthy impact_overclaim -> not verified");
assert.equal(checkerVerifiedGate0(true, { impact_proven: true, prerequisite_overclaim: 1 }), 0, "numeric-truthy prereq_overclaim -> not verified");
// an explicit clean confirmation (overclaim:false) is verified; omitted overclaim fields are already covered above.
assert.equal(checkerVerifiedGate0(true, { impact_proven: true, impact_overclaim: false, prerequisite_overclaim: false }), 1, "explicit clean confirmation -> verified");

// 2. precision then computes honestly: (accepted + verified)/candidate is NOT pinned at 1 for an
//    overclaimed gate0 claim (the whole point of the fix).
const candidate = 1, accepted = 0;
const verifiedOverclaim = checkerVerifiedGate0(true, { impact_proven: true, impact_overclaim: true });
assert.equal((accepted + verifiedOverclaim) / candidate, 0, "overclaimed gate0 -> precision 0, not 1");
const verifiedConfirmed = checkerVerifiedGate0(true, { impact_proven: true });
assert.equal((accepted + verifiedConfirmed) / candidate, 1, "checker-confirmed gate0 -> precision 1 is legitimate");

// 3. source guard: the MLX producer must NOT set verified_artifacts = the self-claim (gate0Ready?1:0),
//    and must derive it from the checker verdict via the helper.
const mlxSrc = fs.readFileSync(path.join(root, "runner", "hunt-mlx.mjs"), "utf8");
assert.ok(!/verified_artifacts:\s*gate0Ready\s*\?/.test(mlxSrc),
  "hunt-mlx must not set verified_artifacts = gate0Ready (the precision=1 bug)");
assert.ok(/checkerVerifiedGate0\(gate0Ready,\s*v\)/.test(mlxSrc),
  "hunt-mlx must derive verified_artifacts from the checker verdict via checkerVerifiedGate0");
// 4. pass/progress must be carried by the dedicated gate0_ready field (both consumers read it), so the
//    precision fix (verified = checker-confirmed) does NOT regress pass when the checker is off/errors.
assert.ok(/gate0_ready:\s*gate0Ready\b/.test(mlxSrc),
  "hunt-mlx must set gate0_ready = gate0Ready so pass stays checker-independent (decoupled from verified_artifacts)");
// 5. the emitter must serialize the FULL payload (no field whitelist), or gate0_ready/verified_artifacts
//    would silently drop and JS pass would regress (reviewer P3).
const moSrc = fs.readFileSync(path.join(root, "runner", "model-outcome.mjs"), "utf8");
assert.ok(/\.\.\.payload/.test(moSrc),
  "model-outcome must spread ...payload (no whitelist) so new payload fields survive serialization");

console.log("ok - model-outcome verified-artifact tests passed");
