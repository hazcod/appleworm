package main

import (
	"fmt"
	"reflect"
	"testing"
)

// Chain-conversion floor. The chain-conversion lane is the exploit-development step that moves a
// proven link to a higher rung or capability. Its rows ranked at 9-22 of the autonomous queue and
// were absent from the 4-row and 8-row windows the hunters actually serve (Codex/MLX yieldN=4,
// Claude PROMPT_YIELD_N=8). APPLEWORM_CHAIN_CONVERSION_FLOOR is a small floor, not a pin.

const chainConversionFloorEnv = "APPLEWORM_CHAIN_CONVERSION_FLOOR"

func chainConversionFloorRow(i int, impact string, ev float64, prio int) yieldNextItem {
	return yieldNextItem{
		Kind:             yieldQueueKindChainConversion,
		Priority:         prio,
		RewardCeilingUSD: 500000,
		ExpectedValue:    ev,
		ImpactClass:      impact,
		NextCommand:      "x",
		LeadKey:          fmt.Sprintf("chain-conversion-lead-%02d", i),
	}
}

func chainConversionFloorFiller(n int) []yieldNextItem {
	items := make([]yieldNextItem, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, yieldNextItem{
			Kind: yieldQueueKindHighRewardLead, Priority: 220 - i, RewardCeilingUSD: 500000,
			NextCommand: "x", LeadKey: fmt.Sprintf("high-reward-lead-%02d", i),
		})
	}
	return items
}

func countChainConversionRows(items []yieldNextItem) int {
	return countYieldItems(items, func(it yieldNextItem) bool { return it.Kind == yieldQueueKindChainConversion })
}

func TestChainConversionFloorConfiguration(t *testing.T) {
	cases := []struct {
		env             string
		floor           int
		s20, s8, s4, s3 int
	}{
		{env: "", floor: 4, s20: 4, s8: 2, s4: 1, s3: 0},
		{env: "0", floor: 0, s20: 0, s8: 0, s4: 0, s3: 0},
		{env: "2", floor: 2, s20: 2, s8: 2, s4: 1, s3: 0},
		{env: "9", floor: 9, s20: 5, s8: 2, s4: 1, s3: 0},
		{env: "-1", floor: 4, s20: 4, s8: 2, s4: 1, s3: 0},
		{env: "many", floor: 4, s20: 4, s8: 2, s4: 1, s3: 0},
	}
	for _, tc := range cases {
		t.Setenv(chainConversionFloorEnv, tc.env)
		if got := yieldNextChainConversionFloor(); got != tc.floor {
			t.Errorf("env %q: floor = %d, want %d", tc.env, got, tc.floor)
		}
		if got := yieldNextChainConversionFloorSlots(20); got != tc.s20 {
			t.Errorf("env %q: slots(20) = %d, want %d", tc.env, got, tc.s20)
		}
		if got := yieldNextChainConversionFloorSlots(8); got != tc.s8 {
			t.Errorf("env %q: slots(8) = %d, want %d", tc.env, got, tc.s8)
		}
		if got := yieldNextChainConversionFloorSlots(4); got != tc.s4 {
			t.Errorf("env %q: slots(4) = %d, want %d", tc.env, got, tc.s4)
		}
		if got := yieldNextChainConversionFloorSlots(3); got != tc.s3 {
			t.Errorf("env %q: slots(3) = %d, want %d", tc.env, got, tc.s3)
		}
	}
}

func TestChainConversionFloorServesTheHunterWindow(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	items := append(chainConversionFloorFiller(24),
		chainConversionFloorRow(0, "kernel-lpe", 1.5, 260),
		chainConversionFloorRow(1, "kernel-lpe", 1.2, 250),
		chainConversionFloorRow(2, "kernel-lpe", 1.0, 240))
	got := diversifyYieldNextItems(items, 8)
	if n := countChainConversionRows(got[:8]); n < 2 {
		t.Fatalf("the hunter window must carry the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:8]))
	}
	// A floor, not a pin: breadth still owns most of the window.
	if n := countYieldItems(got[:8], func(it yieldNextItem) bool { return it.Kind == yieldQueueKindHighRewardLead }); n < 4 {
		t.Fatalf("the chain-conversion floor must not pin the 8-row window: %v", yieldNextKindsForTest(got[:8]))
	}
	if len(got) != len(items) {
		t.Fatalf("the floor reorders, it must not add or drop rows: %d -> %d", len(items), len(got))
	}
}

func TestChainConversionFloorRowIsBuriedWithoutTheFloor(t *testing.T) {
	items := append(chainConversionFloorFiller(24),
		chainConversionFloorRow(0, "triage", 2.0, 260),
		chainConversionFloorRow(1, "kernel-lpe", 1.0, 250),
		chainConversionFloorRow(2, "kernel-lpe", 1.5, 240))
	t.Setenv(chainConversionFloorEnv, "0")
	got := diversifyYieldNextItems(items, 8)
	for _, it := range got[:8] {
		if it.Kind == yieldQueueKindChainConversion && it.LeadKey == "chain-conversion-lead-02" {
			t.Fatalf("without the floor the critical-impact conversion row must not be selected: %v", yieldNextKindsForTest(got[:8]))
		}
	}
	t.Setenv(chainConversionFloorEnv, "")
	gotOn := diversifyYieldNextItems(items, 8)
	found := false
	for _, it := range gotOn[:8] {
		if it.Kind == yieldQueueKindChainConversion && it.LeadKey == "chain-conversion-lead-02" {
			found = true
		}
	}
	if !found {
		t.Fatalf("with the floor the critical-impact conversion row must be served: %v", yieldNextKindsForTest(gotOn[:8]))
	}
}

func TestChainConversionFloorPrefersCriticalImpactAndHigherEV(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	items := append(chainConversionFloorFiller(24),
		chainConversionFloorRow(0, "triage", 2.0, 260),
		chainConversionFloorRow(1, "kernel-lpe", 1.0, 250),
		chainConversionFloorRow(2, "kernel-lpe", 1.5, 240))
	got := diversifyYieldNextItems(items, 4)
	window := got[:4]
	found := false
	for _, it := range window {
		if it.Kind == yieldQueueKindChainConversion && it.LeadKey == "chain-conversion-lead-02" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the 4-row window must carry the critical-impact, higher-EV conversion row: %v", leadKeysOf(window))
	}
	got8 := diversifyYieldNextItems(items, 8)
	window8 := got8[:8]
	seen := map[string]bool{}
	for _, it := range window8 {
		if it.Kind == yieldQueueKindChainConversion {
			seen[it.LeadKey] = true
		}
	}
	if !seen["chain-conversion-lead-02"] || !seen["chain-conversion-lead-01"] {
		t.Fatalf("the 8-row window must pick the two critical-impact rows, got %v", seen)
	}
	if seen["chain-conversion-lead-00"] {
		t.Fatalf("the non-critical conversion row must not take a floor slot: %v", seen)
	}
}

func TestChainConversionFloorProtectsReservedLanes(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	blocker := yieldNextItem{Kind: "blocker-unlock", Priority: 300, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "blocker"}
	frontLocked := yieldNextItem{Kind: yieldQueueKindCapabilityOpportunity, Priority: 250, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: criticalOutputStaleLeadKey}
	runtimeMutation := yieldNextItem{Kind: yieldQueueKindVariantMutation, Priority: 240, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "runtime-mutation"}
	criticalReserved := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 230, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "critical-reserved", CriticalReserved: true}
	hardware := yieldNextItem{Kind: yieldQueueKindHardwareSynthesis, Priority: 220, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "hardware"}
	finishMe := yieldNextItem{Kind: yieldQueueKindConversionPressure, Priority: 200, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "finish-me", FinishMe: true, FinishVictim: "victim"}
	triage := triageFloorItem(0)
	generic := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 190, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "generic"}
	candidate := chainConversionFloorRow(0, "kernel-lpe", 1.5, 260)
	items := []yieldNextItem{blocker, frontLocked, runtimeMutation, criticalReserved, hardware, finishMe, triage, generic, candidate}
	got := reassertYieldNextChainConversionFloor(items, 8)
	window := got[:8]
	if n := countChainConversionRows(window); n != 1 {
		t.Fatalf("the floor must pull the candidate into the window, got %d: %v", n, yieldNextKindsForTest(window))
	}
	for _, protected := range []string{"blocker", criticalOutputStaleLeadKey, "runtime-mutation", "critical-reserved", "hardware", "finish-me", triage.LeadKey} {
		found := false
		for _, it := range window {
			if it.LeadKey == protected {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("the floor must not displace protected row %q: %v", protected, leadKeysOf(window))
		}
	}
	if len(got) != len(items) {
		t.Fatalf("the floor swaps rows, it must not add or drop any: %d -> %d", len(items), len(got))
	}
}

func TestChainConversionFloorNeverDisplacesTheFront(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	items := []yieldNextItem{
		{Kind: "blocker-unlock", Priority: 300, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "blocker"},
		{Kind: yieldQueueKindCapabilityOpportunity, Priority: 250, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: criticalOutputStaleLeadKey},
		{Kind: yieldQueueKindHighRewardLead, Priority: 230, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "critical-reserved", CriticalReserved: true},
		{Kind: yieldQueueKindHardwareSynthesis, Priority: 220, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: "hardware"},
		chainConversionFloorRow(0, "kernel-lpe", 1.5, 260),
	}
	got := reassertYieldNextChainConversionFloor(items, 4)
	if !reflect.DeepEqual(leadKeysOf(got[:4]), leadKeysOf(items[:4])) {
		t.Fatalf("when every window row is protected the floor must leave the window untouched: %v", leadKeysOf(got[:4]))
	}
}

func TestChainConversionFloorCoexistsWithFinishMeAndTriageFloors(t *testing.T) {
	t.Setenv("APPLEWORM_VARIANT_TRIAGE_FLOOR", "")
	t.Setenv(yieldNextFinishMeFloorEnv, "")
	t.Setenv(chainConversionFloorEnv, "")
	items := append(chainConversionFloorFiller(16), triageFloorItem(0), triageFloorItem(1), triageFloorItem(2))
	items = append(items, finishMeFloorRow(0), finishMeFloorRow(1), finishMeFloorRow(2))
	items = append(items,
		chainConversionFloorRow(0, "kernel-lpe", 1.5, 260),
		chainConversionFloorRow(1, "kernel-lpe", 1.2, 250),
		chainConversionFloorRow(2, "kernel-lpe", 1.0, 240))
	got := diversifyYieldNextItems(items, 12)
	if n := countChainConversionRows(got[:12]); n < 3 {
		t.Fatalf("chain-conversion floor must survive the other floors, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
	if n := countTriageRows(got[:12]); n < 3 {
		t.Fatalf("triage floor must survive the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
	if n := countFinishMeRows(got[:12]); n < 3 {
		t.Fatalf("finish-me floor must survive the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
}

func TestChainConversionFloorAdmits100kRows(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	low := yieldNextItem{
		Kind: yieldQueueKindChainConversion, Priority: 200, RewardCeilingUSD: 100000,
		ExpectedValue: 1.0, ImpactClass: "sandbox-escape", NextCommand: "x",
		LeadKey: "chain-conversion-lead-100k",
	}
	items := append(chainConversionFloorFiller(24), low)
	got := diversifyYieldNextItems(items, 8)
	found := false
	for _, it := range got[:8] {
		if it.Kind == yieldQueueKindChainConversion && it.LeadKey == low.LeadKey {
			found = true
		}
	}
	if !found {
		t.Fatalf("the floor must fill a slot with a 100k payout conversion when no 250k+ candidate exists: %v", yieldNextKindsForTest(got[:8]))
	}
}

func TestChainConversionFloorDisplacesLowPayoutConversionRow(t *testing.T) {
	t.Setenv(chainConversionFloorEnv, "")
	low := yieldNextItem{
		Kind: yieldQueueKindChainConversion, Priority: 190, RewardCeilingUSD: 25000,
		ExpectedValue: 0.2, ImpactClass: "tcc-bypass", NextCommand: "x",
		LeadKey: "chain-conversion-lead-low",
	}
	items := append(chainConversionFloorFiller(7), low)
	items = append(items, chainConversionFloorRow(0, "kernel-lpe", 1.5, 260))
	got := reassertYieldNextChainConversionFloor(items, 8)
	window := got[:8]
	if n := countChainConversionRows(window); n != 1 {
		t.Fatalf("the floor must swap the low-payout conversion row for the desired candidate, got %d: %v", n, yieldNextKindsForTest(window))
	}
	found := false
	for _, it := range window {
		if it.LeadKey == "chain-conversion-lead-00" {
			found = true
		}
		if it.LeadKey == low.LeadKey {
			t.Fatalf("the low-payout conversion row must yield its slot: %v", leadKeysOf(window))
		}
	}
	if !found {
		t.Fatalf("the desired conversion candidate must sit in the window: %v", leadKeysOf(window))
	}
}
