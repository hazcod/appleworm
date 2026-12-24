package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditWalledEscalationsReopensServicedAdministrativePark(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "apple-cve-cve-2026-64749-macos-26-6-kernel"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			lead: {
				LeadKey:    lead,
				Surface:    "variant-diff",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: autoBacklogDeferReason,
			},
		})
	})
	RecordOutcome(AttemptResult{Lead: lead, Surface: "variant-diff", Strategy: "semantic-diff", Outcome: "hold"})

	dry := AuditWalledEscalations(WallAuditOptions{})
	if len(dry.Entries) != 1 || dry.Entries[0].Decision != WallAuditReopenNow || dry.Entries[0].Category != "admin-park-serviced" {
		t.Fatalf("bad dry-run entry: %+v", dry.Entries)
	}
	if dry.Applied != 0 {
		t.Fatalf("dry-run applied rows: %+v", dry)
	}

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 1 {
		t.Fatalf("applied=%d want 1: %+v", applied.Applied, applied.Entries)
	}
	row := ListEscalations("open")[0]
	if row.LeadKey != lead || row.WallReason != "" || row.NextMutation == "" {
		t.Fatalf("row not reopened with mutation: %+v", row)
	}
}

func TestAuditWalledEscalationsReopensWeakHardWallAndParksResourceWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	hardwareWall := "hard_wall:software-only RTI endpoint synthesis; flag=not_applicable; failed=software-substitute-to-distinct-consumer-Gate0-artifact; alternate=Simulator/CoreDevice/lockdown-Handoff-replay/pure-XPC-replay/local-endpoint-shaping; root_cause=live paired Universal Control/iPhone-Mirroring session must mint per-session endpoint and M2 lacks producer plus no paired device/session"
	preTargetWall := "hard_wall:primitive=verify-vm;flag=not_applicable;failed=PRE_TARGET tart-vm: a healthy Tart VM for the target macOS build is not available;alternate=use host-native verification or repair the Tart base image and reopen;root_cause=tart-vm requires a working Tart VM base for the exact target build"
	hostPolicyWall := "hard_wall:primitive=managed GUI admission;flag=not_applicable;failed=PRE_TARGET host-policy: operator-managed host policy denied the GUI lane before target trigger;alternate=wait for policy delta and re-run admission preflight;root_cause=host-policy blocks the runner before any Apple target receives input"
	companionWall := "hard_wall:primitive=owned peer admission;flag=not_applicable;failed=PRE_TARGET companion-absent: no owned iPhone/iPad companion was available before target trigger;alternate=attach owned companion and re-run admission preflight;root_cause=companion-absent blocks delivery before any Apple target receives input"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"weak": {
				LeadKey:    "weak",
				Surface:    "variant-diff",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: "hard_wall: ran once, probably patched",
			},
			"resource": {
				LeadKey:    "resource",
				Surface:    "rapportd RTI",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: hardwareWall,
			},
			"pretarget": {
				LeadKey:    "pretarget",
				Surface:    "verify-vm",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: preTargetWall,
			},
			"pretarget-policy": {
				LeadKey:    "pretarget-policy",
				Surface:    "managed host policy",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: hostPolicyWall,
			},
			"pretarget-companion": {
				LeadKey:    "pretarget-companion",
				Surface:    "owned companion admission",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: companionWall,
			},
		})
	})

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 5 {
		t.Fatalf("applied=%d want 5: %+v", applied.Applied, applied.Entries)
	}
	entries := map[string]WallAuditEntry{}
	for _, entry := range applied.Entries {
		entries[entry.LeadKey] = entry
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("open") {
		rows[row.LeadKey] = row
	}
	if rows["weak"].Status != StatusOpen || rows["weak"].AttemptsSinceProgress != 0 || rows["weak"].PreTargetBlocked {
		t.Fatalf("weak hard wall not reopened for direct reverify: %+v", rows["weak"])
	}
	if rows["resource"].Status != StatusOpen || rows["resource"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["resource"].PreTargetBlockedSet || !rows["resource"].PreTargetBlocked {
		t.Fatalf("resource wall not reopened as parked pre-target blocker: %+v", rows["resource"])
	}
	if rows["pretarget"].Status != StatusOpen || rows["pretarget"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget"].PreTargetBlockedSet || !rows["pretarget"].PreTargetBlocked {
		t.Fatalf("typed pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget"])
	}
	if rows["pretarget-policy"].Status != StatusOpen || rows["pretarget-policy"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget-policy"].PreTargetBlockedSet || !rows["pretarget-policy"].PreTargetBlocked {
		t.Fatalf("host-policy pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget-policy"])
	}
	if entries["pretarget-policy"].Decision != WallAuditRequeueResource || entries["pretarget-policy"].Category != "resource-blocker:host-policy" || !strings.Contains(rows["pretarget-policy"].NextMutation, "failure_subtype=host-policy") {
		t.Fatalf("host-policy wall not categorized with typed resource recheck: entry=%+v row=%+v", entries["pretarget-policy"], rows["pretarget-policy"])
	}
	if rows["pretarget-companion"].Status != StatusOpen || rows["pretarget-companion"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget-companion"].PreTargetBlockedSet || !rows["pretarget-companion"].PreTargetBlocked {
		t.Fatalf("companion-absent pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget-companion"])
	}
	if entries["pretarget-companion"].Decision != WallAuditRequeueResource || entries["pretarget-companion"].Category != "resource-blocker:companion-absent" || !strings.Contains(rows["pretarget-companion"].NextMutation, "failure_subtype=companion-absent") {
		t.Fatalf("companion-absent wall not categorized with typed resource recheck: entry=%+v row=%+v", entries["pretarget-companion"], rows["pretarget-companion"])
	}
}

func TestAuditWalledEscalationsKeepsRealHardWallAndSubmittedRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	real := "hard_wall:primitive=OOB read; flag=commpage-user; failed=no controlled store reached; alternate=tried two-channel grooming; root_cause=load faults before any attacker-controlled store"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"real": {
				LeadKey:    "real",
				Surface:    "ImageIO",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				Evidence:   "work/leads/real/evidence/wall.txt",
				WallReason: real,
			},
			"submissions/pkg": {
				LeadKey:    "submissions/pkg",
				Surface:    "submissions/pkg",
				Stage:      StageArtifact,
				Status:     StatusWalled,
				WallReason: autoQuarantineReason,
			},
		})
	})

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 0 {
		t.Fatalf("applied=%d want 0: %+v", applied.Applied, applied.Entries)
	}
	if len(ListEscalations("open")) != 0 {
		t.Fatalf("terminal rows should remain walled: %+v", ListEscalations("open"))
	}
}


func TestAuditWalledEscalationsReopensReachedGate0ArtifactConversionWall(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	artDir := filepath.Join(root, "work", "leads", "etc", "evidence")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	art := filepath.Join(artDir, "crash.ips")
	if err := os.WriteFile(art, []byte("fault"), 0o644); err != nil {
		t.Fatal(err)
	}
	convWall := "hard_wall:primitive=nv::DecompressETC_EAC controlled OOB write; flag=commpage-user arb-write not captured; failed=conversion of the controlled write to a captured Target Flag; alternate=three groom shapes tried; root_cause=PAC gates the stored pointer before the flag read"
	realWallMissingEv := "hard_wall:primitive=OOB read; flag=commpage-user; failed=no controlled store reached; alternate=tried two-channel grooming; root_cause=load faults before any attacker-controlled store"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"reached-conversion": {
				LeadKey: "reached-conversion", Surface: "ImageIOXPCService",
				Stage: StageControl, Status: StatusWalled,
				Evidence: art, WallReason: convWall,
			},
			"reached-backlog": {
				LeadKey: "reached-backlog", Surface: "qlmanage",
				Stage: StageArtifact, Status: StatusWalled,
				Evidence: art, WallReason: autoBacklogDeferReason,
			},
			"fabricated-primitive": {
				LeadKey: "fabricated-primitive", Surface: "wasm",
				Stage: StagePrimitive, Status: StatusWalled,
				Evidence: "", WallReason: "hard_wall:primitive=none-real (venice-fabricated); flag=n/a; failed=evidence absent; alternate=none; root_cause=phantom",
			},
			"artifact-missing-file": {
				LeadKey: "artifact-missing-file", Surface: "x",
				Stage: StageArtifact, Status: StatusWalled,
				Evidence: "work/leads/etc/evidence/missing-file-does-not-exist.ips", WallReason: realWallMissingEv,
			},
			"submitted-dup": {
				LeadKey: "submitted-dup", Surface: "y",
				Stage: StageControl, Status: StatusWalled,
				Evidence: art, WallReason: "submitted: OE123; duplicate of already-sent",
			},
		})
	})

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	entries := map[string]WallAuditEntry{}
	for _, e := range applied.Entries {
		entries[e.LeadKey] = e
	}
	if entries["reached-conversion"].Decision != WallAuditReopenNow || entries["reached-conversion"].Category != "reached-gate0-artifact-wall" {
		t.Fatalf("reached conversion wall not reopened: %+v", entries["reached-conversion"])
	}
	if entries["reached-backlog"].Decision != WallAuditReopenNow || entries["reached-backlog"].Category != "reached-gate0-artifact-wall" {
		t.Fatalf("backlog park on banked artifact not reopened: %+v", entries["reached-backlog"])
	}
	if entries["fabricated-primitive"].Decision == WallAuditReopenNow {
		t.Fatalf("fabricated primitive (no artifact) must not auto-reopen as banked artifact: %+v", entries["fabricated-primitive"])
	}
	if entries["artifact-missing-file"].Category == "reached-gate0-artifact-wall" {
		t.Fatalf("staged-artifact with missing evidence file must not count as banked artifact: %+v", entries["artifact-missing-file"])
	}
	if entries["submitted-dup"].Decision != WallAuditStayWalled {
		t.Fatalf("submitted terminal must stay walled even with a banked artifact: %+v", entries["submitted-dup"])
	}
	rows := map[string]Escalation{}
	for _, r := range ListEscalations("open") {
		rows[r.LeadKey] = r
	}
	if rows["reached-conversion"].Status != StatusOpen || rows["reached-conversion"].WallReason != "" || rows["reached-conversion"].NextMutation == "" || rows["reached-conversion"].PreTargetBlocked {
		t.Fatalf("reached-conversion not reopened actionable: %+v", rows["reached-conversion"])
	}
}


func TestAuditWalledEscalationsRecapturesReachedArtifactWithMissingEvidence(t *testing.T) {
	SetDataRoot(t.TempDir())
	gone := "work/leads/etc/evidence/evicted-artifact-does-not-exist.ips"
	realWall := "hard_wall:primitive=controlled OOB write; flag=commpage-user not captured; failed=conversion of the controlled write; alternate=two groom shapes; root_cause=PAC gate on the stored pointer"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"lost-artifact": {
				LeadKey: "lost-artifact", Surface: "ImageIOXPCService",
				Stage: StageArtifact, Status: StatusWalled,
				Evidence: gone, WallReason: realWall,
			},
			"lost-artifact-backlog": {
				LeadKey: "lost-artifact-backlog", Surface: "qlmanage",
				Stage: StageControl, Status: StatusWalled,
				Evidence: gone, WallReason: autoBacklogDeferReason,
			},
			"sub-artifact-no-recapture": {
				LeadKey: "sub-artifact-no-recapture", Surface: "wasm",
				Stage: StagePrimitive, Status: StatusWalled,
				Evidence: gone, WallReason: realWall,
			},
		})
	})
	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	entries := map[string]WallAuditEntry{}
	for _, e := range applied.Entries {
		entries[e.LeadKey] = e
	}
	if entries["lost-artifact"].Decision != WallAuditReopenNow || entries["lost-artifact"].Category != "reached-artifact-evidence-missing" {
		t.Fatalf("lost artifact not reopened for recapture: %+v", entries["lost-artifact"])
	}
	if entries["lost-artifact-backlog"].Decision != WallAuditReopenNow || entries["lost-artifact-backlog"].Category != "reached-artifact-evidence-missing" {
		t.Fatalf("backlog park on lost artifact not reopened for recapture: %+v", entries["lost-artifact-backlog"])
	}
	if entries["sub-artifact-no-recapture"].Category == "reached-artifact-evidence-missing" {
		t.Fatalf("sub-artifact stage must not trigger recapture: %+v", entries["sub-artifact-no-recapture"])
	}
	for _, r := range ListEscalations("open") {
		if r.LeadKey == "lost-artifact" {
			if r.WallReason != "" || !strings.Contains(r.NextMutation, "RECAPTURE_GATE0_ARTIFACT") || r.PreTargetBlocked {
				t.Fatalf("recapture row not reopened actionable: %+v", r)
			}
		}
	}
}


func TestAuditWalledReachedArtifactRespectsReattemptCooldown(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	artDir := filepath.Join(root, "work", "leads", "cd", "evidence")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	art := filepath.Join(artDir, "crash.ips")
	if err := os.WriteFile(art, []byte("fault"), 0o644); err != nil {
		t.Fatal(err)
	}
	convWall := "hard_wall:primitive=controlled OOB write; flag=commpage-user not captured; failed=conversion; alternate=two shapes; root_cause=PAC gate"
	now := time.Now().Unix()
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"fresh-wall": {
				LeadKey: "fresh-wall", Surface: "ImageIOXPCService",
				Stage: StageControl, Status: StatusWalled,
				Evidence: art, WallReason: convWall,
				LastAttemptUnix: now - 60, AttemptsSinceProgress: 3,
			},
			"stale-wall": {
				LeadKey: "stale-wall", Surface: "ImageIOXPCService",
				Stage: StageControl, Status: StatusWalled,
				Evidence: art, WallReason: convWall,
				LastAttemptUnix: now - 1000000, AttemptsSinceProgress: 3,
			},
		})
	})
	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	entries := map[string]WallAuditEntry{}
	for _, e := range applied.Entries {
		entries[e.LeadKey] = e
	}
	if entries["fresh-wall"].Decision != WallAuditStayWalled || entries["fresh-wall"].Category != "reached-artifact-cooldown" {
		t.Fatalf("freshly-walled reached-artifact must rest on cooldown, not reopen (churn): %+v", entries["fresh-wall"])
	}
	if entries["stale-wall"].Decision != WallAuditReopenNow || entries["stale-wall"].Category != "reached-gate0-artifact-wall" {
		t.Fatalf("stale reached-artifact must re-drive after cooldown: %+v", entries["stale-wall"])
	}
	open := map[string]Escalation{}
	for _, r := range ListEscalations("open") {
		open[r.LeadKey] = r
	}
	if _, ok := open["fresh-wall"]; ok {
		t.Fatalf("fresh-wall must stay walled during cooldown")
	}
	if r, ok := open["stale-wall"]; !ok || r.AttemptsSinceProgress <= 0 {
		t.Fatalf("stale-wall must reopen with AttemptsSinceProgress preserved+bumped (not reset to 0): %+v", r)
	}
}
