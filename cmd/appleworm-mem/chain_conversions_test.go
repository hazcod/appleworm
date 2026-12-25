package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
)

func TestChainConversionReportFromEscalations(t *testing.T) {
	old := learning.DataRoot()
	dir := t.TempDir()
	learning.SetDataRoot(dir)
	t.Cleanup(func() { learning.SetDataRoot(old) })
	rows := map[string]learning.Escalation{
		"a": {LeadKey: "a", Surface: "a-s", ComponentClass: "x", Requires: learning.PositionAppSandbox, Grants: learning.PositionUID501, GrantRung: ips.RungArbitraryWrite, Stage: learning.StageArtifact, Status: learning.StatusSubmitted},
		"b": {LeadKey: "b", Surface: "b-s", ComponentClass: "y", Requires: learning.PositionUID501, Grants: learning.PositionKernel, GrantRung: ips.RungArbitraryWrite, Stage: learning.StageBoundary, Status: learning.StatusOpen},
	}
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(filepath.Join(dir, "escalations.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rep := buildChainConversionReport(0, "", "", "")
	if len(rep.Plans) == 0 {
		t.Fatalf("want conversion plans for the loose/rung-capped chain, got none (templates=%d)", rep.Templates)
	}
	for _, p := range rep.Plans {
		if p.TemplateID == "" || p.NextExperiment == "" || p.Oracle == "" {
			t.Fatalf("plan missing template/experiment/oracle: %+v", p)
		}
		if p.EVGain <= 0 {
			t.Fatalf("plan EV gain must be positive: %+v", p)
		}
	}
	// Filters must narrow the queue without inventing plans.
	if got := buildChainConversionReport(0, "b", "rung", ""); len(got.Plans) == 0 {
		t.Fatalf("lead/kind filter dropped the rung conversion for b")
	}
	if got := buildChainConversionReport(0, "no-such-lead", "", ""); len(got.Plans) != 0 {
		t.Fatalf("unknown lead filter must yield zero plans, got %d", len(got.Plans))
	}
	if got := buildChainConversionReport(0, "", "", "kernel"); len(got.Plans) == 0 {
		t.Fatalf("position filter dropped the kernel conversion")
	}
	if got := buildChainConversionReport(0, "", "", "no-such-position"); len(got.Plans) != 0 {
		t.Fatalf("unknown position filter must yield zero plans, got %d", len(got.Plans))
	}
	// A lead leased by another worker must be annotated busy=true so the hunter skips it.
	if !learning.LeaseLead("b", "other-worker", 600) {
		t.Fatalf("LeaseLead(b) failed")
	}
	got := buildChainConversionReport(0, "b", "", "")
	if len(got.Plans) == 0 {
		t.Fatalf("lead filter dropped b after lease")
	}
	for _, p := range got.Plans {
		if !p.Busy {
			t.Fatalf("plan for leased lead b must be busy=true: %+v", p)
		}
	}
	// An unleased lead stays busy=false.
	gotA := buildChainConversionReport(0, "a", "", "")
	for _, p := range gotA.Plans {
		if p.Busy {
			t.Fatalf("plan for unleased lead a must not be busy: %+v", p)
		}
	}
}

func TestChainConversionDossierBlocksMatchLeaseGate(t *testing.T) {
	old := learning.DataRoot()
	dir := t.TempDir()
	learning.SetDataRoot(filepath.Join(dir, "data", "learning"))
	t.Cleanup(func() { learning.SetDataRoot(old) })
	leadRoot := filepath.Join(dir, "data", "work", "leads")
	now := int64(1798192000)
	writeManifest := func(key string, m learning.LeadWorkspaceManifest) {
		d := filepath.Join(leadRoot, key)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(d, "manifest.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest("closed-lead", learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: "closed-lead", Status: "closed",
		CloseReason: "CONVERSION-ARM HARD WALL (register-control -> pc-control @ kernel)",
		UpdatedUnix: now, ClosedUnix: now, AttemptCount: 15,
	})
	writeManifest("open-lead", learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: "open-lead", Status: "open",
		UpdatedUnix: now, AttemptCount: 3,
	})
	plans := []learning.ChainConversionPlan{
		{LeadKey: "closed-lead"},
		{LeadKey: "open-lead"},
		{LeadKey: "missing-lead"},
		{LeadKey: "closed-lead", BlockedBy: "already-blocked"},
	}
	applyChainConversionDossierBlocks(plans)
	if plans[0].BlockedBy == "" {
		t.Fatalf("closed current-build dossier must carry blocked= so the hunter skips a lease it cannot claim")
	}
	if plans[1].BlockedBy != "" {
		t.Fatalf("open dossier must stay leaseable, got blocked=%q", plans[1].BlockedBy)
	}
	if plans[2].BlockedBy != "" {
		t.Fatalf("missing dossier must stay leaseable, got blocked=%q", plans[2].BlockedBy)
	}
	if plans[3].BlockedBy != "already-blocked" {
		t.Fatalf("existing block reason must be preserved, got %q", plans[3].BlockedBy)
	}
}

func TestChainConversionBlocksApplyToGapFillPlans(t *testing.T) {
	// EscalationHardLeaseBlocks keys rows by trimYieldPrefix(LeadKey); the plan lookup uses the
	// lead routing identity. Normalisation must bridge yield: prefixes, case, and finding-signature
	// spellings, and applyChainConversionBlocks must stamp gap-fill plans that never went through
	// ChainConversionPlansWithBlocks.
	raw := map[string]string{
		"yield:nfsv4-1-back-channel-callback-cb-sequence-slot25-seq0-4-current-build": "escalation-pre-target-prerequisite-blocked",
		"leak|lead:Some-Lead": "escalation-resource-blocker",
	}
	norm := normalizeChainConversionBlocks(raw)
	if norm["nfsv4-1-back-channel-callback-cb-sequence-slot25-seq0-4-current-build"] == "" {
		t.Fatalf("yield: prefix was not normalised: %v", norm)
	}
	if norm["some-lead"] == "" {
		t.Fatalf("finding-signature prefix/case was not normalised: %v", norm)
	}
	plans := []learning.ChainConversionPlan{
		{LeadKey: "yield:nfsv4-1-back-channel-callback-cb-sequence-slot25-seq0-4-current-build"},
		{LeadKey: "some-lead"},
		{LeadKey: "unblocked-lead"},
		{LeadKey: "yield:nfsv4-1-back-channel-callback-cb-sequence-slot25-seq0-4-current-build", BlockedBy: "already-blocked"},
	}
	applyChainConversionBlocks(plans, norm)
	if plans[0].BlockedBy != "escalation-pre-target-prerequisite-blocked" {
		t.Fatalf("gap-fill plan must carry its hard lease block, got %q", plans[0].BlockedBy)
	}
	if plans[1].BlockedBy != "escalation-resource-blocker" {
		t.Fatalf("finding-signature plan must carry its hard lease block, got %q", plans[1].BlockedBy)
	}
	if plans[2].BlockedBy != "" {
		t.Fatalf("unblocked plan must stay unblocked, got %q", plans[2].BlockedBy)
	}
	if plans[3].BlockedBy != "already-blocked" {
		t.Fatalf("existing block reason must be preserved, got %q", plans[3].BlockedBy)
	}
}
