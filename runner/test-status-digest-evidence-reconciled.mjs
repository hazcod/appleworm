// Test: packageEvidenceUnreconciledRows gates PACKAGE READY on typed regate_surfaced rows.
// Run: node runner/test_notify_gate.mjs  (from ~/appleworm). Imports the live module WITHOUT
// running main() (main-guard), using the injectable surfacedRows seam.
import assert from "node:assert";
import { packageEvidenceUnreconciledRows } from "./status-digest.mjs";

// The exact StreamingUnzip surfaced rows that shipped the false READY (as in data/learning/regate_surfaced.json).
const surfaced = [
  { lead: "com-apple-streamingunzipservice-target-flag-commpage-user", verdict: "oob-read-dos", reason: "banked escalation fails current gates", evidence: "work/leads/submissions_1797203526-com-apple-streamingunzipservice-conversion/evidence/x.ips" },
  { lead: "submissions/1797203526-com-apple-streamingunzipservice-conversion", verdict: "oob-read-dos", reason: "banked escalation fails current gates", evidence: "submissions/1797203526-com-apple-streamingunzipservice-conversion/apple/evidence/y.ips" },
];

// The addendum row (CamelCase dir on disk) — matching must be case-insensitive.
const row = { target: "submissions/1797203526-com-apple-StreamingUnzipService-conversion", base_package: "submissions/1797348817-streamingunzipservice-resume-state", status: "addendum-ready" };

// 1) a surfaced row for this package's dir => unreconciled (gate fires => ERROR, not READY).
const hit = packageEvidenceUnreconciledRows(row, surfaced);
assert(hit.length >= 1, `expected >=1 unreconciled row for the StreamingUnzip package, got ${hit.length}`);

// 2) an unrelated package => no match => READY allowed.
const other = packageEvidenceUnreconciledRows({ target: "submissions/9999-unrelated-thing", base_package: "" }, surfaced);
assert.equal(other.length, 0, "unrelated package must not be gated");

// 3) empty surfaced set (post-fix steady state) => reconciled => READY allowed.
assert.equal(packageEvidenceUnreconciledRows(row, []).length, 0, "no surfaced rows => reconciled");

// 4) base_package identity also matches (addendum whose base ticket dir is surfaced).
const byBase = packageEvidenceUnreconciledRows(
  { target: "submissions/does-not-match", base_package: "submissions/1797203526-com-apple-StreamingUnzipService-conversion" },
  [{ lead: "submissions/1797203526-com-apple-streamingunzipservice-conversion", verdict: "oob-read-dos", reason: "x", evidence: "e" }],
);
assert(byBase.length >= 1, "base_package identity must also gate");

console.log("PASS notify-gate helper (4 cases)");
