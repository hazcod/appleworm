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
