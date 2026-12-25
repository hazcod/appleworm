package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func conversionFixture(lead string) learning.ChainConversionPlan {
	return learning.ChainConversionPlan{
		LeadKey:          lead,
		Kind:             learning.ChainConversionRung,
		From:             "register-control",
		To:               "pc-control/code-exec",
		Position:         learning.PositionKernel,
		EVGain:           10,
		GapEV:            20,
		Chains:           2,
		TemplateID:       "register-control-to-pc-control-kernel",
		TemplateName:     "Register control -> arbitrary write (grooming) -> PC control (kernel)",
		RequiredArtifacts: []string{"write readback oracle", "PC-control artifact"},
		Oracle:           "write readback oracle + PC-control artifact + marker effect",
		NextExperiment:   "groom a colliding victim object and overwrite a callback field",
		LeadNextMutation: "RECAPTURE_GATE0_ARTIFACT",
	}
}

func TestChainConversionItemsFilterDedupeAndContract(t *testing.T) {
	plan := conversionFixture("lead-a")
	blocked := conversionFixture("lead-b")
	blocked.BlockedBy = "escalation-pre-target-prerequisite-blocked"
	busy := conversionFixture("lead-c")
	busy.Busy = true
	cooling := conversionFixture("lead-d")
	cooling.CoolingDownSec = 600
	emptyNext := conversionFixture("lead-e")
	emptyNext.NextExperiment = ""
	emptyLead := conversionFixture("")
	plans := []learning.ChainConversionPlan{plan, blocked, busy, cooling, emptyNext, emptyLead, plan}

	escs := map[string]learning.Escalation{
		"lead-a": {
			LeadKey:     "lead-a",
			ImpactClass: learning.ImpactKernelRCEPAC,
			Delivery:    string(learning.DeliveryNetworkPacket),
			Interaction: string(learning.InteractionNone),
		},
	}
	items := chainConversionItems(plans, escs, nil)
	if len(items) != 1 {
		t.Fatalf("exactly one deduped runnable plan expected: %+v", items)
	}
	item := items[0]
	if item.Kind != yieldQueueKindChainConversion || item.LeadKey != "lead-a" {
		t.Fatalf("wrong kind/lead: %+v", item)
	}
	if item.RewardCeilingUSD != learning.PayoutZeroClickKernel {
		t.Fatalf("remote kernel-rce-pac ceiling must be the zero-click kernel payout: got %d", item.RewardCeilingUSD)
	}
	if item.ConversionContract == nil {
		t.Fatalf("conversion contract must be present: %+v", item)
	}
	if item.ConversionContract.PatternKind != "register-control-to-pc-control-kernel" ||
		item.ConversionContract.TrustedField != "register-control" ||
		item.ConversionContract.InputShape != "pc-control/code-exec" ||
		item.ConversionContract.Consumer != string(learning.PositionKernel) {
		t.Fatalf("conversion contract must carry the conversion fields: %+v", item.ConversionContract)
	}
	if item.Skill != "kernel-groom-matrix" {
		t.Fatalf("kernel conversion must carry the kernel grooming skill: %q", item.Skill)
	}
	for _, want := range []string{"register-control -> pc-control/code-exec @ kernel", "RECAPTURE_GATE0_ARTIFACT", "chain conversions"} {
		if !strings.Contains(item.Why+item.NextCommand+item.RequiredArtifact, want) {
			t.Fatalf("row must carry %q: why=%q next=%q required=%q", want, item.Why, item.NextCommand, item.RequiredArtifact)
		}
	}
	// Priority: base + min(50, 3*EVGain) + min(30, 0.5*GapEV) = 190 + 30 + 10 = 230.
	if item.Priority != chainConversionBasePrio+30+10 {
		t.Fatalf("priority formula mismatch: got %d want %d", item.Priority, chainConversionBasePrio+30+10)
	}
}

func TestChainConversionItemsDecayAndAttemptCap(t *testing.T) {
	plan := conversionFixture("lead-a")
	escs := map[string]learning.Escalation{}
	base := chainConversionItems([]learning.ChainConversionPlan{plan}, escs, nil)[0].Priority
	rec := func(n int) []learning.FeedbackRecord {
		var r []learning.FeedbackRecord
		for i := 0; i < n; i++ {
			r = append(r, learning.FeedbackRecord{Kind: "action", Lead: "lead-a", Lane: yieldQueueKindChainConversion})
		}
		return r
	}
	if got := chainConversionItems([]learning.ChainConversionPlan{plan}, escs, rec(1)); len(got) != 1 || got[0].Priority != base-chainConversionDecay {
		t.Fatalf("one attempt must decay priority by %d: %+v", chainConversionDecay, got)
	}
	if got := chainConversionItems([]learning.ChainConversionPlan{plan}, escs, rec(chainConversionMaxAttempts)); len(got) != 0 {
		t.Fatalf("attempt cap reached: conversion must stop being offered: %+v", got)
	}
	// General hunt feedback on the lead (no conversion lane) must not decay or cap the conversion row.
	general := make([]learning.FeedbackRecord, 0, chainConversionMaxAttempts+2)
	for i := 0; i < chainConversionMaxAttempts+2; i++ {
		general = append(general, learning.FeedbackRecord{Kind: "action", Lead: "lead-a", Lane: "kernel-oob-read"})
	}
	if got := chainConversionItems([]learning.ChainConversionPlan{plan}, escs, general); len(got) != 1 || got[0].Priority != base {
		t.Fatalf("unrelated-lane feedback must not decay or cap the conversion row: %+v", got)
	}
	// The plan's own template lane counts as a conversion attempt.
	template := []learning.FeedbackRecord{{Kind: "action", Lead: "lead-a", Lane: plan.TemplateID}}
	if got := chainConversionItems([]learning.ChainConversionPlan{plan}, escs, template); len(got) != 1 || got[0].Priority != base-chainConversionDecay {
		t.Fatalf("template-lane feedback must decay priority by %d: %+v", chainConversionDecay, got)
	}
}

func TestChainConversionRewardCeilingFallbacks(t *testing.T) {
	kernel := conversionFixture("lead-k")
	if got := chainConversionRewardCeiling(kernel, learning.Escalation{}); got != learning.PayoutSandboxToKernel {
		t.Fatalf("kernel fallback ceiling: got %d want %d", got, learning.PayoutSandboxToKernel)
	}
	user := conversionFixture("lead-u")
	user.Position = learning.PositionUID501
	if got := chainConversionRewardCeiling(user, learning.Escalation{}); got != learning.PayoutSandboxToData {
		t.Fatalf("uid501 fallback ceiling: got %d want %d", got, learning.PayoutSandboxToData)
	}
	root := conversionFixture("lead-r")
	root.Position = learning.PositionRoot
	if got := chainConversionRewardCeiling(root, learning.Escalation{}); got != learning.PayoutRootPrivesc {
		t.Fatalf("root fallback ceiling: got %d want %d", got, learning.PayoutRootPrivesc)
	}
	// Typed escalation wins over the position fallback.
	typed := learning.Escalation{LeadKey: "lead-k", ImpactClass: learning.ImpactKernelRCEPAC, Delivery: string(learning.DeliveryIOKitUserClient), Interaction: string(learning.InteractionNone)}
	if got := chainConversionRewardCeiling(kernel, typed); got != learning.PayoutSandboxToKernel {
		t.Fatalf("typed kernel ceiling: got %d want %d", got, learning.PayoutSandboxToKernel)
	}
}
