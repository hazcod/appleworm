package learning

import (
	"strings"
	"testing"
)

func TestAnnotateChainGapsWithLeads(t *testing.T) {
	gaps := []ChainGap{
		{From: PositionRemoteNetwork, To: PositionAppSandbox, EV: 26.4, BlockedChains: 16},
		{From: PositionBrowserRenderer, To: PositionUID501, EV: 3.8, BlockedChains: 4},
	}
	escs := []Escalation{
		{LeadKey: "boundary-lead", Status: StatusOpen, Stage: StageBoundary,
			Requires: PositionRemoteNetwork, Grants: PositionAppSandbox},
		{LeadKey: "primitive-lead", Status: StatusOpen, Stage: StagePrimitive,
			Requires: PositionRemoteNetwork, Grants: PositionAppSandbox,
			GrantCapability: string(CapabilityInfoLeak),
			NextMutation:   "run the generator harness\nwith the new seed"},
		{LeadKey: "closed-lead", Status: StatusSubmitted, Stage: StageArtifact,
			Requires: PositionRemoteNetwork, Grants: PositionAppSandbox},
		{LeadKey: "other-lead", Status: StatusOpen, Stage: StageBoundary,
			Requires: PositionBrowserRenderer, Grants: PositionUID501},
	}
	out := AnnotateChainGapsWithLeads(gaps, escs)
	if len(out) != len(gaps) {
		t.Fatalf("len(out)=%d want %d", len(out), len(gaps))
	}
	// Input gaps must not be mutated.
	if len(gaps[0].OpenLeads) != 0 {
		t.Fatalf("input gap mutated: %+v", gaps[0].OpenLeads)
	}
	ls := out[0].OpenLeads
	if len(ls) != 2 {
		t.Fatalf("remote-network->app-sandbox leads=%d want 2: %+v", len(ls), ls)
	}
	if ls[0].LeadKey != "primitive-lead" || ls[1].LeadKey != "boundary-lead" {
		t.Fatalf("leads not sorted by stage desc: %+v", ls)
	}
	if ls[0].GrantCapability != string(CapabilityInfoLeak) {
		t.Fatalf("grant capability=%q", ls[0].GrantCapability)
	}
	if ls[0].NextMutation != "run the generator harness with the new seed" {
		t.Fatalf("next mutation=%q", ls[0].NextMutation)
	}
	if len(out[1].OpenLeads) != 1 || out[1].OpenLeads[0].LeadKey != "other-lead" {
		t.Fatalf("browser-renderer->uid501 leads=%+v", out[1].OpenLeads)
	}
}

func TestAnnotateChainGapsWithLeadsLimitAndTruncation(t *testing.T) {
	gap := ChainGap{From: PositionRemoteNetwork, To: PositionAppSandbox}
	var escs []Escalation
	for i := 0; i < ChainGapLeadLimit+3; i++ {
		escs = append(escs, Escalation{
			LeadKey:  "lead-" + string(rune('a'+i)),
			Status:   StatusOpen,
			Stage:    StageBoundary,
			Requires: PositionRemoteNetwork,
			Grants:   PositionAppSandbox,
			NextMutation: strings.Repeat("x", 500),
		})
	}
	out := AnnotateChainGapsWithLeads([]ChainGap{gap}, escs)
	if len(out[0].OpenLeads) != ChainGapLeadLimit {
		t.Fatalf("leads=%d want %d", len(out[0].OpenLeads), ChainGapLeadLimit)
	}
	if !strings.HasSuffix(out[0].OpenLeads[0].NextMutation, "...") {
		t.Fatalf("next mutation not truncated: %q", out[0].OpenLeads[0].NextMutation)
	}
	if len([]rune(out[0].OpenLeads[0].NextMutation)) > 403 {
		t.Fatalf("next mutation too long: %d", len([]rune(out[0].OpenLeads[0].NextMutation)))
	}
}

func TestAnnotateChainGapsWithLeadsSkipsSameComponent(t *testing.T) {
	gap := ChainGap{From: PositionRemoteNetwork, To: PositionBrowserRenderer,
		VictimContext: "com.apple.WebKit.WebContent"}
	escs := []Escalation{
		{LeadKey: "same-component-lead", Status: StatusOpen, Stage: StageControl,
			Requires: PositionRemoteNetwork, Grants: PositionBrowserRenderer,
			ComponentClass: "com.apple.WebKit.WebContent"},
		{LeadKey: "other-component-lead", Status: StatusOpen, Stage: StagePrimitive,
			Requires: PositionRemoteNetwork, Grants: PositionBrowserRenderer,
			ComponentClass: "com.apple.Safari"},
	}
	out := AnnotateChainGapsWithLeads([]ChainGap{gap}, escs)
	if len(out[0].OpenLeads) != 1 || out[0].OpenLeads[0].LeadKey != "other-component-lead" {
		t.Fatalf("same-component lead not filtered: %+v", out[0].OpenLeads)
	}
}
