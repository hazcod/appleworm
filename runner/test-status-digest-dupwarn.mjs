import assert from "node:assert";
import { packageSubmittedDupTickets } from "./status-digest.mjs";

// The helper consumes the Go matcher's typed JSON via an injection seam (rawJson),
// so the parse/extract contract is tested without shelling out to the binary.
assert.deepEqual(
  packageSubmittedDupTickets("submissions/x", JSON.stringify({ component_tickets: ["OE11044868891238"] })),
  ["OE11044868891238"],
  "extracts component_tickets from the dup-check JSON");

assert.deepEqual(
  packageSubmittedDupTickets("submissions/x", JSON.stringify({ component_tickets: ["OE1", "OE2"] })),
  ["OE1", "OE2"],
  "multiple tickets preserved");

assert.deepEqual(
  packageSubmittedDupTickets("submissions/x", JSON.stringify({ component_tickets: [] })),
  [],
  "empty tickets -> []");

assert.deepEqual(
  packageSubmittedDupTickets("submissions/x", JSON.stringify({ stable_slug: "x", component: "y" })),
  [],
  "missing component_tickets field -> []");

assert.deepEqual(
  packageSubmittedDupTickets("submissions/x", "not json at all"),
  [],
  "malformed JSON -> [] (graceful, never throws into the notifier)");

console.log("PASS: packageSubmittedDupTickets (5 cases)");
