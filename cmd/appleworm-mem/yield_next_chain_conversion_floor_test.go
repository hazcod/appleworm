package main

import (
	"fmt"
	"reflect"
	"testing"
)

// chain-conversion floor.
//
// The chain-conversion lane is the exploit-development step that moves a proven link to a higher
// rung or capability (e.g. arbitrary-read -> pc-control/code-exec @ kernel). Its rows ranked at 9-22
// of the autonomous queue and were ABSENT from the 4-row and 8-row windows the hunters actually serve
// (Codex/MLX yieldN=4, Claude PROMPT_YIELD_N=8), so the highest-EV conversion plans were only worked
// when an agent happened to name them. APPLEWORM_CHAIN_CONVERSION_FLOOR reserves a small floor of
// high-payout conversion rows in the served window, preferring typed critical-impact classes and
// higher EV gain. It is a floor, not a pin.

func chainConversionFloorRow(i int, impact string, ev float64, prio int) yieldNextItem {
	return yieldNextItem{
		Kind: yieldQueueKindChainConversion, Priority: prio,
		LeadKey: fmt.Sprintf("chain-conversion-%02d", i), Stage: "chain-conversion",
		ImpactClass: impact, RewardCeilingUSD: 500000, ExpectedValue: ev, NextCommand: "x",
		ConversionContract: &yieldConversionContract{ChangedLeaf: "leaf", RejectIf: "reject"},
	}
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
		t.Setenv(yieldNextChainConversionFloorEnv, tc.env)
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
			t.Errorf("env %q: slots(4) = %d, want %d (the live Codex/MLX hunter window)", tc.env, got, tc.s4)
		}
		if got := yieldNextChainConversionFloorSlots(3); got != tc.s3 {
			t.Errorf("env %q: slots(3) = %d, want %d (a window under four rows carries no floor)", tc.env, got, tc.s3)
		}
		if got := yieldNextChainConversionFloorSlots(1); got != 0 {
			t.Errorf("env %q: a one-row window carries no floor, got %d", tc.env, got)
		}
	}
}

func TestChainConversionFloorServesTheHunterWindow(t *testing.T) {
	// 24 high-payout breadth rows outrank the conversion rows, burying them past the 8-row window.
	items := finishMeFloorFiller(24)
	for i := 0; i < 4; i++ {
		items = append(items, chainConversionFloorRow(i, "kernel-lpe", 5, 120-i))
	}
	t.Setenv(yieldNextChainConversionFloorEnv, "")
	got := diversifyYieldNextItems(items, 8)
	if n := countChainConversionRows(got[:8]); n < 2 {
		t.Fatalf("the 8-row hunter window must carry the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:8]))
	}
	if len(got) != len(items) {
		t.Fatalf("the floor reorders, it must not add or drop rows: %d -> %d", len(items), len(got))
	}
	// A floor, not a pin: breadth still owns most of the window.
	if n := countYieldItems(got[:8], func(it yieldNextItem) bool { return it.Kind == yieldQueueKindHighRewardLead }); n < 4 {
		t.Fatalf("the chain-conversion floor must not pin the 8-row window: %v", yieldNextKindsForTest(got[:8]))
	}
}

func TestChainConversionFloorRowIsBuriedWithoutTheFloor(t *testing.T) {
	items := finishMeFloorFiller(24)
	for i := 0; i < 4; i++ {
		items = append(items, chainConversionFloorRow(i, "kernel-lpe", 5, 120-i))
	}
	t.Setenv(yieldNextChainConversionFloorEnv, "0")
	got := diversifyYieldNextItems(items, 8)
	if n := countChainConversionRows(got[:8]); n > 1 {
		t.Fatalf("with the floor off only the single front promotion may serve a conversion row, got %d: %v", n, yieldNextKindsForTest(got[:8]))
	}
}

func TestChainConversionFloorPrefersCriticalImpactAndHigherEV(t *testing.T) {
	t.Setenv(yieldNextChainConversionFloorEnv, "")
	// Window of displaceable breadth rows, then conversion candidates beyond the window.
	items := finishMeFloorFiller(8)
	items = append(items,
		chainConversionFloorRow(0, "", 10, 210),            // unknown class, high EV
		chainConversionFloorRow(1, "kernel-lpe", 5, 200),   // A tier, lower EV
		chainConversionFloorRow(2, "kernel-lpe", 12, 190),  // A tier, highest EV
		chainConversionFloorRow(3, "tcc-bypass", 20, 230),  // B tier, highest EV
		chainConversionFloorRow(4, "zero-click-rce", 1, 180), // S tier, lowest EV
	)
	got := reassertYieldNextChainConversionFloor(items, 8)
	window := got[:8]
	// slots(8) = 2: the S-tier row wins on class, then the A-tier row with the highest EV.
	if !reflect.DeepEqual([]string{window[7].LeadKey, window[6].LeadKey}, []string{"chain-conversion-04", "chain-conversion-02"}) {
		t.Fatalf("floor must prefer critical class then EV gain, got window=%v", leadKeysOf(window))
	}
}

func TestChainConversionFloorProtectsReservedLanes(t *testing.T) {
	t.Setenv(yieldNextChainConversionFloorEnv, "")
	blocker := yieldNextItem{Kind: "blocker-unlock", Priority: 249, LeadKey: "blocker", NextCommand: "x"}
	finish := finishMeFloorRow(0)
	triage := triageFloorItem(0)
	variantDiff := yieldNextItem{Kind: yieldQueueKindVariantDiff, Priority: 202, LeadKey: "variant-diff", RewardCeilingUSD: 250000, NextCommand: "x"}
	reserved := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "critical-reserved", RewardCeilingUSD: 2000000, NextCommand: "x", CriticalReserved: true}
	hardware := yieldNextItem{Kind: yieldQueueKindHardwareSynthesis, Priority: 102, LeadKey: "hardware", NextCommand: "x"}
	displaceable := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 190, LeadKey: "displaceable", RewardCeilingUSD: 2000000, NextCommand: "x"}
	items := []yieldNextItem{blocker, finish, triage, variantDiff, reserved, hardware, displaceable, displaceable}
	items = append(items, chainConversionFloorRow(0, "kernel-lpe", 5, 120))
	got := reassertYieldNextChainConversionFloor(items, 8)
	if got[7].Kind != yieldQueueKindChainConversion {
		t.Fatalf("floor must swap into the displaceable back-half row, got window=%v", yieldNextKindsForTest(got[:8]))
	}
	for i := 0; i < 6; i++ {
		if got[i].LeadKey != items[i].LeadKey {
			t.Fatalf("protected row %d moved: got %q want %q", i, got[i].LeadKey, items[i].LeadKey)
		}
	}
}

func TestChainConversionFloorNeverDisplacesTheFront(t *testing.T) {
	t.Setenv(yieldNextChainConversionFloorEnv, "")
	// Back half protected, front half protected except index 1: the floor falls back to index 1.
	items := []yieldNextItem{
		{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "front", RewardCeilingUSD: 2000000, NextCommand: "x"},
		{Kind: yieldQueueKindHighRewardLead, Priority: 190, LeadKey: "displaceable", RewardCeilingUSD: 2000000, NextCommand: "x"},
		{Kind: "blocker-unlock", Priority: 249, LeadKey: "blocker", NextCommand: "x"},
		finishMeFloorRow(0),
		triageFloorItem(0),
		{Kind: yieldQueueKindVariantDiff, Priority: 202, LeadKey: "variant-diff", RewardCeilingUSD: 250000, NextCommand: "x"},
		{Kind: yieldQueueKindHardwareSynthesis, Priority: 102, LeadKey: "hardware", NextCommand: "x"},
		{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "critical-reserved", RewardCeilingUSD: 2000000, NextCommand: "x", CriticalReserved: true},
	}
	items = append(items, chainConversionFloorRow(0, "kernel-lpe", 5, 120))
	got := reassertYieldNextChainConversionFloor(items, 8)
	if got[1].Kind != yieldQueueKindChainConversion {
		t.Fatalf("floor must fall back to the front half (index 1), got window=%v", yieldNextKindsForTest(got[:8]))
	}
	if got[0].LeadKey != "front" {
		t.Fatalf("floor must never displace index 0, got %q", got[0].LeadKey)
	}
	// Only index 0 displaceable: no victim, so the candidate stays beyond the window.
	items2 := []yieldNextItem{
		{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "front", RewardCeilingUSD: 2000000, NextCommand: "x"},
		{Kind: "blocker-unlock", Priority: 249, LeadKey: "blocker", NextCommand: "x"},
		finishMeFloorRow(0),
		triageFloorItem(0),
		{Kind: yieldQueueKindVariantDiff, Priority: 202, LeadKey: "variant-diff", RewardCeilingUSD: 250000, NextCommand: "x"},
		{Kind: yieldQueueKindHardwareSynthesis, Priority: 102, LeadKey: "hardware", NextCommand: "x"},
		{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "critical-reserved", RewardCeilingUSD: 2000000, NextCommand: "x", CriticalReserved: true},
		{Kind: yieldQueueKindHighRewardLead, Priority: 195, LeadKey: "critical-reserved-2", RewardCeilingUSD: 2000000, NextCommand: "x", CriticalReserved: true},
	}
	items2 = append(items2, chainConversionFloorRow(0, "kernel-lpe", 5, 120))
	got2 := reassertYieldNextChainConversionFloor(items2, 8)
	if countChainConversionRows(got2[:8]) != 0 {
		t.Fatalf("with no displaceable victim the floor must leave the window untouched: %v", yieldNextKindsForTest(got2[:8]))
	}
}

func TestChainConversionFloorCoexistsWithFinishMeAndTriageFloors(t *testing.T) {
	t.Setenv(yieldNextChainConversionFloorEnv, "")
	t.Setenv("APPLEWORM_VARIANT_TRIAGE_FLOOR", "")
	t.Setenv(yieldNextFinishMeFloorEnv, "")
	items := finishMeFloorFiller(16)
	for i := 0; i < 3; i++ {
		items = append(items, triageFloorItem(i))
	}
	for i := 0; i < 3; i++ {
		items = append(items, finishMeFloorRow(i))
	}
	for i := 0; i < 4; i++ {
		items = append(items, chainConversionFloorRow(i, "kernel-lpe", 5, 120-i))
	}
	got := diversifyYieldNextItems(items, 12)
	if n := countFinishMeRows(got[:12]); n < 3 {
		t.Fatalf("finish-me floor must survive the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
	if n := countTriageRows(got[:12]); n < 3 {
		t.Fatalf("triage floor must survive the chain-conversion floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
	if n := countChainConversionRows(got[:12]); n < 3 {
		t.Fatalf("chain-conversion floor must survive the other floors, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
}
