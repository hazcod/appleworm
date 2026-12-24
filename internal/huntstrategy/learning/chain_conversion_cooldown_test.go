package learning

import (
	"testing"
	"time"
)

// Fix #1 (conversion-churn): a reached-primitive conversion lead on its escalation stale backoff must
// not be re-served as the first `chain conversions` plan every cycle. DemoteCoolingDownPlans stably
// demotes cooling-down plans below runnable ones WITHOUT parking/terminating/dropping them (GATE-0c).

func TestDemoteCoolingDownPlansKeepsRunnableFirst(t *testing.T) {
	plans := []ChainConversionPlan{
		{LeadKey: "appleraid-heap", EVGain: 9.0}, // top EV, but cooling down
		{LeadKey: "other-conv", EVGain: 2.0},     // lower EV, runnable
	}
	out := DemoteCoolingDownPlans(plans, map[string]int64{"appleraid-heap": 600})
	if out[0].LeadKey != "other-conv" {
		t.Fatalf("runnable lower-EV plan must sort first; got %q", out[0].LeadKey)
	}
	if out[1].LeadKey != "appleraid-heap" || out[1].CoolingDownSec != 600 {
		t.Fatalf("cooling-down plan must be demoted with CoolingDownSec set; got %q sec=%d", out[1].LeadKey, out[1].CoolingDownSec)
	}
	if len(out) != 2 {
		t.Fatalf("cooling-down plan must stay listed (GATE-0c), got %d plans", len(out))
	}
}

func TestDemoteCoolingDownPlansStableWithinGroups(t *testing.T) {
	plans := []ChainConversionPlan{
		{LeadKey: "a", EVGain: 5.0},
		{LeadKey: "b", EVGain: 8.0}, // cooling down
		{LeadKey: "c", EVGain: 3.0},
	}
	out := DemoteCoolingDownPlans(plans, map[string]int64{"b": 120})
	if out[0].LeadKey != "a" || out[1].LeadKey != "c" || out[2].LeadKey != "b" {
		t.Fatalf("expected runnable a,c then cooling b; got %q,%q,%q", out[0].LeadKey, out[1].LeadKey, out[2].LeadKey)
	}
	if out[2].CoolingDownSec != 120 {
		t.Fatalf("b must carry CoolingDownSec=120, got %d", out[2].CoolingDownSec)
	}
}

func TestDemoteCoolingDownPlansCoolingActionableAboveBlocked(t *testing.T) {
	// A cooling-but-ACTIONABLE plan must rank ABOVE unpickable (blocked/busy) plans, so a small top-N
	// truncation can't drop the actionable lead in favour of plans the steer can't pick. Input EV order
	// puts the unpickable high-EV plans first; the tiering must still float the actionable one to the top.
	plans := []ChainConversionPlan{
		{LeadKey: "blocked-hi", EVGain: 9.0, BlockedBy: "lease"},
		{LeadKey: "busy-hi", EVGain: 8.0, Busy: true},
		{LeadKey: "cooling-actionable", EVGain: 2.0},
	}
	out := DemoteCoolingDownPlans(plans, map[string]int64{"cooling-actionable": 300})
	if out[0].LeadKey != "cooling-actionable" {
		t.Fatalf("cooling-but-actionable plan must outrank unpickable blocked/busy plans; got %q first", out[0].LeadKey)
	}
	if out[0].CoolingDownSec != 300 {
		t.Fatalf("cooling-actionable must carry CoolingDownSec=300, got %d", out[0].CoolingDownSec)
	}
}

func TestDemoteCoolingDownPlansNoCooldownsUnchanged(t *testing.T) {
	plans := []ChainConversionPlan{{LeadKey: "a", EVGain: 5.0}, {LeadKey: "b", EVGain: 3.0}}
	out := DemoteCoolingDownPlans(plans, nil)
	if len(out) != 2 || out[0].LeadKey != "a" || out[1].LeadKey != "b" {
		t.Fatalf("no cooldowns must preserve order; got %v", out)
	}
}

func TestEscalationStaleCooldownsByStalenessNotStatus(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	// Cooldown is a function of no-progress backoff, NOT status. A stale OPEN row and a stale WALLED row
	// both cool down (the reached-primitive conversions the loop keeps alive are WALLED -- an open-only
	// filter would miss the actual churn, e.g. appleraid-applelvmgroup-heap-grooming asp=15 status=walled);
	// a fresh (asp=0) row does not cool regardless of status.
	writeEscalations(map[string]Escalation{
		"open-stale": {LeadKey: "open-stale", Surface: "QL", Stage: StagePrimitive, Status: StatusOpen, Evidence: "e",
			Attempts: 40, AttemptsSinceProgress: 40, LastAttemptUnix: now},
		"walled-stale": {LeadKey: "walled-stale", Surface: "QL", Stage: StagePrimitive, Status: StatusWalled, Evidence: "e",
			Attempts: 40, AttemptsSinceProgress: 40, LastAttemptUnix: now},
		"open-fresh": {LeadKey: "open-fresh", Surface: "QL", Stage: StagePrimitive, Status: StatusOpen, Evidence: "e",
			Attempts: 1, AttemptsSinceProgress: 0, LastAttemptUnix: now},
	})
	cds := EscalationStaleCooldowns(now)
	if cds[leadRoutingIdentity("open-stale")] <= 0 {
		t.Fatalf("stale open row must cool, got %d", cds[leadRoutingIdentity("open-stale")])
	}
	if cds[leadRoutingIdentity("walled-stale")] <= 0 {
		t.Fatalf("stale WALLED row (the reached-primitive conversion churn) must cool, got %d", cds[leadRoutingIdentity("walled-stale")])
	}
	if _, ok := cds[leadRoutingIdentity("open-fresh")]; ok {
		t.Fatal("a fresh (asp=0) row must not cool regardless of status")
	}
}
