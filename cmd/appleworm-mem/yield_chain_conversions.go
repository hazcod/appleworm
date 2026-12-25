package main

import (
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
)

// Chain-conversion lane: the unified bounty-yield queue's consumer of the chain composer's
// conversion plans (`chain conversions`). A conversion plan is the exploit-development step that
// moves a proven link to a higher rung or capability (e.g. register-control -> pc-control/code-exec
// @ kernel, or info-leak -> code-exec @ uid501-unsandboxed). Surfacing it as a TOP YIELD ITEM lets
// the frontier hunter lease the lead and drive the concrete conversion instead of re-hunting an
// equivalent low-tier lead.
const (
	chainConversionBasePrio    = 190 // + EVGain / gap-demand boost, capped below
	chainConversionEVBoostCap  = 50  // + min(50, 3 x EVGain)
	chainConversionGapBoostCap = 30  // + min(30, 0.5 x GapEV)
	chainConversionMaxPrio     = 270
	chainConversionDecay       = 15 // priority lost per earlier feedback attempt on the lead
	chainConversionMaxAttempts = 6  // leases per lead before the conversion row stops being offered
)

func yieldNextFromChainConversions(opts yieldNextOptions) []yieldNextItem {
	rep := buildChainConversionReport(0, "", "", "")
	escs := map[string]learning.Escalation{}
	for _, e := range learning.ListEscalations("") {
		escs[e.LeadKey] = e
		if qk := learning.EscalationQueueKey(e.LeadKey); qk != "" && qk != e.LeadKey {
			escs[qk] = e
		}
	}
	return chainConversionItems(rep.Plans, escs, opts.feedback)
}

func chainConversionItems(plans []learning.ChainConversionPlan, escs map[string]learning.Escalation, records []learning.FeedbackRecord) []yieldNextItem {
	seen := map[string]bool{}
	var items []yieldNextItem
	for _, p := range plans {
		if p.BlockedBy != "" || p.Busy || p.CoolingDownSec > 0 {
			continue
		}
		if strings.TrimSpace(p.LeadKey) == "" || strings.TrimSpace(p.NextExperiment) == "" {
			continue
		}
		id := learning.LeadRoutingIdentity(p.LeadKey)
		if seen[id] {
			continue
		}
		seen[id] = true
		attempts := chainConversionAttempts(p, records)
		if attempts >= chainConversionMaxAttempts {
			continue
		}
		priority := chainConversionBasePrio +
			minInt(chainConversionEVBoostCap, int(p.EVGain*3)) +
			minInt(chainConversionGapBoostCap, int(p.GapEV*0.5)) -
			chainConversionDecay*minInt(attempts, 3)
		priority = minInt(chainConversionMaxPrio, priority)

		e := escs[p.LeadKey]
		if e.LeadKey == "" {
			e = escs[learning.EscalationQueueKey(p.LeadKey)]
		}
		ceiling := chainConversionRewardCeiling(p, e)
		impact := ""
		if class := learning.EscalationImpactClass(e); class.Critical() {
			impact = string(class)
		}
		skill := "appleworm-exploit-pattern-templates"
		if p.Position == learning.PositionKernel {
			skill = "kernel-groom-matrix"
		}
		required := strings.Join(p.RequiredArtifacts, "; ")
		if required == "" {
			required = p.Oracle
		}
		if required == "" {
			required = fmt.Sprintf("distinct-victim artifact proving %s -> %s @ %s", p.From, p.To, p.Position)
		}
		leadNext := strings.TrimSpace(p.LeadNextMutation)
		if leadNext == "" {
			leadNext = strings.TrimSpace(p.NextExperiment)
		}
		why := fmt.Sprintf("chain conversion %s -> %s @ %s (EVGain %.2f, gap EV %.2f, %d chain(s), template %s): %s",
			p.From, p.To, p.Position, p.EVGain, p.GapEV, p.Chains, p.TemplateName, leadNext)
		nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem chain conversions -compact -n 12 -lead %s",
			shellQuote(p.LeadKey), shellQuote(p.LeadKey))
		items = append(items, yieldNextItem{
			Kind:             yieldQueueKindChainConversion,
			Priority:         priority,
			LeadKey:          p.LeadKey,
			Stage:            "chain-conversion",
			RewardCeilingUSD: ceiling,
			Skill:            skill,
			ExpectedValue:    p.EVGain,
			ImpactClass:      impact,
			NextCommand:      nextCommand,
			Why:              why,
			RequiredArtifact: required,
			RejectIf:         "same low-tier artifact packaged without the printed conversion step; conversion artifact not captured in a distinct victim",
			ConversionContract: &yieldConversionContract{
				ChangedLeaf:     p.LeadKey,
				PatternKind:     p.TemplateID,
				TrustedField:    p.From,
				Consumer:        string(p.Position),
				InputShape:      p.To,
				TriggerCommand:  p.NextExperiment,
				Observer:        p.Oracle,
				RejectIf:        "conversion artifact not captured in a distinct victim; same low-tier artifact packaged without the printed conversion step",
				ConversionSteps: p.ConversionSteps,
			},
		})
	}
	return items
}

// chainConversionAttempts counts feedback records that actually worked this conversion lane: the
// generic chain-conversion lane or the plan's own template lane. General hunt feedback on the lead
// (verify/static-audit rows recorded without a conversion lane) must not decay or cap the conversion
// row, or a lead with a long hunt history silently disappears from the conversion queue.
func chainConversionAttempts(p learning.ChainConversionPlan, records []learning.FeedbackRecord) int {
	actions, observations := 0, 0
	for _, r := range records {
		if !strings.EqualFold(strings.TrimSpace(r.Lead), p.LeadKey) {
			continue
		}
		lane := strings.TrimSpace(r.Lane)
		if lane != yieldQueueKindChainConversion && !strings.EqualFold(lane, strings.TrimSpace(p.TemplateID)) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			actions++
		case "observation":
			observations++
		}
	}
	return max(actions, observations)
}

// chainConversionRewardCeiling prices the conversion's target rung at the lead's typed impact
// class and delivery, using the single-source Apple payout table. When no escalation row is
// available it falls back to the target position's bracket.
func chainConversionRewardCeiling(p learning.ChainConversionPlan, e learning.Escalation) int {
	if e.LeadKey != "" && e.ImpactClass != "" {
		return learning.ApplePayoutCeilingUSD(e.ImpactClass, ips.RungCodeExec, learning.Delivery(e.Delivery), learning.Interaction(e.Interaction))
	}
	switch p.Position {
	case learning.PositionKernel:
		return learning.PayoutSandboxToKernel
	case learning.PositionRoot, learning.PositionRootSIPProtected:
		return learning.PayoutRootPrivesc
	case learning.PositionUID501, learning.PositionOtherUIDDaemon:
		return learning.PayoutSandboxToData
	default:
		return learning.PayoutFloor
	}
}
