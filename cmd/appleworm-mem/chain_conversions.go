package main

import (
	"flag"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// `chain conversions`: the exploit-development work queue. It aggregates the typed conversions the
// chain composer already emits (rung: arbitrary-read -> pc-control/code-exec; capability: info-leak ->
// code-exec at a shared position), matches each to a reusable exploit pattern template, and ranks by
// marginal EV gain. The hunter reads this instead of guessing the next conversion step.

func buildChainConversionReport(top int, lead, kind, position string) learning.ChainConversionReport {
	build, ctx := chainContextNow()
	r := refreshChainCandidates(true)
	_ = ctx
	templates := learning.LoadPatternTemplates()
	blocks := learning.EscalationHardLeaseBlocks(time.Now().Unix())
	normBlocks := normalizeChainConversionBlocks(blocks)
	plans := learning.ChainConversionPlansWithBlocks(r.Candidates, templates, normBlocks)
	// Attach the lead's escalation context (build, evidence, concrete next_mutation) so the plan's
	// next step is the lead-specific work already queued, not only the generic template shape.
	escs := map[string]learning.Escalation{}
	var escList []learning.Escalation
	for _, e := range learning.ListEscalations("") {
		escs[e.LeadKey] = e
		escList = append(escList, e)
	}
	// Gap-filling leads that are not links in any candidate chain get no candidate-derived plan.
	// Emit one from the gap's open leads so the conversion queue covers the composer's biggest
	// missing transitions, not only leads that already appear in a candidate.
	haveLead := map[string]bool{}
	for _, p := range plans {
		haveLead[learning.LeadRoutingIdentity(p.LeadKey)] = true
	}
	gapsWithLeads := learning.AnnotateChainGapsWithLeads(r.Gaps, escList)
	for _, p := range learning.GapFillConversionPlans(gapsWithLeads, escs, templates, r.Probabilities.ConversionP) {
		id := learning.LeadRoutingIdentity(p.LeadKey)
		if haveLead[id] {
			continue
		}
		haveLead[id] = true
		plans = append(plans, p)
	}
	// Gap-fill plans are built from open gap leads, not candidate links, so ChainConversionPlansWithBlocks
	// never saw them. Apply the same hard lease blocks here: a gap-fill lead parked on a pre-target
	// prerequisite (e.g. nfsv4-1 prerequisite-missing) must carry blocked= so the hunter skips it and the
	// yield queue does not emit a row the autonomous lease-block filter then drops.
	applyChainConversionBlocks(plans, normBlocks)
	// A closed current-build lead dossier is refused by `lease` (LeadDossierBudgetBlocked) even when
	// the escalation row is still open. Stamp that same blocker onto the plan so the hunter's
	// "first plan without blocked=" pick is actually leaseable instead of pivoting after a blocked
	// lease (MLX conversion cycles repeatedly leased closed cd9660 dossiers and got blocked).
	applyChainConversionDossierBlocks(plans)
	plans = learning.AnnotateConversionPlansWithLeads(plans, escs)
	// Attach missing-transition demand: a lead whose Requires -> Grants fills a high-EV ChainGap is
	// high-leverage even when its own EVGain is modest. Rank by EVGain + GapEV so gap-filling leads
	// surface at the top of the queue instead of sitting below the top-N cut.
	plans = learning.AnnotateConversionPlansWithGapDemand(plans, escs, r.Gaps)
	sort.SliceStable(plans, func(i, j int) bool {
		pi, pj := plans[i].EVGain+plans[i].GapEV, plans[j].EVGain+plans[j].GapEV
		if pi != pj {
			return pi > pj
		}
		if plans[i].EVGain != plans[j].EVGain {
			return plans[i].EVGain > plans[j].EVGain
		}
		return plans[i].LeadKey < plans[j].LeadKey
	})
	if lead != "" {
		filtered := make([]learning.ChainConversionPlan, 0, len(plans))
		for _, p := range plans {
			if strings.Contains(strings.ToLower(p.LeadKey), strings.ToLower(lead)) {
				filtered = append(filtered, p)
			}
		}
		plans = filtered
	}
	if kind != "" {
		filtered := make([]learning.ChainConversionPlan, 0, len(plans))
		for _, p := range plans {
			if strings.EqualFold(p.Kind, kind) {
				filtered = append(filtered, p)
			}
		}
		plans = filtered
	}
	if position != "" {
		filtered := make([]learning.ChainConversionPlan, 0, len(plans))
		for _, p := range plans {
			if strings.EqualFold(string(p.Position), position) {
				filtered = append(filtered, p)
			}
		}
		plans = filtered
	}
	// Annotate plans whose lead is currently leased by another worker, so the hunter can
	// pick the first RUNNABLE plan instead of re-leasing a busy one (queue saturation).
	for i := range plans {
		plans[i].Busy = yieldNextLeadLeaseActive(plans[i].LeadKey)
	}
	// Demote conversion plans whose lead is on its escalation stale backoff below runnable ones, so the
	// hunter first-runnable pick rotates instead of re-picking the same backed-off high-EV lead every
	// cycle (the conversion-churn the overseer flagged). The lead stays listed (GATE-0c), returning to
	// its EV rank once the SAME cooldown NextEscalation enforces elapses.
	plans = learning.DemoteCoolingDownPlans(plans, learning.EscalationStaleCooldowns(time.Now().Unix()))
	if top > 0 && len(plans) > top {
		plans = plans[:top]
	}
	return learning.ChainConversionReport{TargetBuild: build, Plans: plans, Templates: len(templates)}
}

// normalizeChainConversionBlocks rekeys hard lease blocks by the lead routing identity the plan
// lookup uses, so a yield: prefix, case difference, or finding-signature spelling on the escalation
// row still blocks its plan.
func normalizeChainConversionBlocks(blocks map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range blocks {
		if id := learning.LeadRoutingIdentity(k); id != "" {
			out[id] = v
		}
	}
	return out
}

// applyChainConversionBlocks stamps the hard lease blocker onto every plan whose lead is blocked,
// leaving an already-blocked plan's reason intact. Gap-fill plans bypass ChainConversionPlansWithBlocks,
// so the report calls this after appending them.
func applyChainConversionBlocks(plans []learning.ChainConversionPlan, blocks map[string]string) {
	if len(blocks) == 0 {
		return
	}
	for i := range plans {
		if plans[i].BlockedBy != "" {
			continue
		}
		if reason, ok := blocks[learning.LeadRoutingIdentity(plans[i].LeadKey)]; ok {
			plans[i].BlockedBy = reason
		}
	}
}

// applyChainConversionDossierBlocks stamps the closed-current-build dossier blocker onto plans whose
// lead dossier suppresses leasing. `lease` refuses such a lead via LeadDossierBudgetBlocked even
// when the escalation row is still open, so the conversion queue must carry the same blocked= token
// or hunters pick a plan they cannot lease and pivot away from the conversion lane.
func applyChainConversionDossierBlocks(plans []learning.ChainConversionPlan) {
	for i := range plans {
		if plans[i].BlockedBy != "" {
			continue
		}
		if block, ok := learning.LeadDossierBudgetBlocked(plans[i].LeadKey, "", "", ""); ok {
			plans[i].BlockedBy = block.Reason
		}
	}
}

func cmdChainConversions(args []string) {
	fs := flag.NewFlagSet("chain conversions", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the conversion work queue as JSON")
	compact := fs.Bool("compact", false, "one line per plan (for the hunter prompt budget)")
	top := fs.Int("n", 10, "maximum conversion plans to print (0 = all)")
	lead := fs.String("lead", "", "filter plans whose lead key contains this text")
	kind := fs.String("kind", "", "filter by conversion kind: rung|capability")
	position := fs.String("position", "", "filter by conversion position (e.g. uid501-unsandboxed, other-uid-daemon, root, app-sandbox)")
	_ = fs.Parse(args)
	rep := buildChainConversionReport(*top, *lead, *kind, *position)
	if *jsonOut {
		emitJSON(rep)
		return
	}
	fmt.Printf("chain conversions on build %q: %d plan(s), %d pattern template(s)\n", rep.TargetBuild, len(rep.Plans), rep.Templates)
	for i, p := range rep.Plans {
		if *compact {
			blocked := ""
			if p.BlockedBy != "" {
				blocked = " | blocked=" + p.BlockedBy
			}
			if p.Busy {
				blocked += " | busy=true"
			}
			if p.CoolingDownSec > 0 {
				blocked += fmt.Sprintf(" | cooldown=%ds", p.CoolingDownSec)
			}
			if p.LeadNextMutation != "" {
				blocked += " | lead-next=" + oneLineTruncHeadTail(p.LeadNextMutation, 320, 140)
			}
			if len(p.ConversionSteps) > 0 {
				blocked += " | steps=" + oneLineTruncHeadTail(strings.Join(p.ConversionSteps, "; "), 260, 120)
			}
			if len(p.RequiredArtifacts) > 0 {
				blocked += " | required=" + oneLineTruncHeadTail(strings.Join(p.RequiredArtifacts, "; "), 180, 80)
			}
			if p.LeadStatus != "" && p.LeadStatus != "open" {
				blocked += " | lead-status=" + p.LeadStatus
			}
			if p.LeadBuild != "" {
				blocked += " | lead-build=" + p.LeadBuild
			}
			if p.LeadEvidenceMissing {
				blocked += " | lead-evidence-missing=true"
			}
			if p.GapEV > 0 {
				blocked += fmt.Sprintf(" | gap-ev=%.2f gap-blocked=%d gap=%s->%s", p.GapEV, p.GapBlocked, p.GapFrom, p.GapTo)
			}
			fmt.Printf("%2d. +%.2f EV %-10s %s: %s -> %s @ %s | template=%s | oracle=%s%s\n",
				i+1, p.EVGain, p.Kind, p.LeadKey, p.From, p.To, p.Position, p.TemplateID, p.Oracle, blocked)
			continue
		}
		fmt.Printf("%2d. +%.3f EV  %-10s %s (%d chain(s))\n", i+1, p.EVGain, p.Kind, p.LeadKey, p.Chains)
		fmt.Printf("    convert: %s -> %s @ %s\n", p.From, p.To, p.Position)
		fmt.Printf("    template: %s (%s)\n", p.TemplateID, p.TemplateName)
		fmt.Printf("    next: %s\n", p.NextExperiment)
		if p.Oracle != "" {
			fmt.Printf("    oracle: %s\n", p.Oracle)
		}
		if p.LeadBuild != "" || p.LeadStatus != "" || p.LeadEvidence != "" {
			fmt.Printf("    lead: build=%s status=%s attempts-since-progress=%d evidence=%s\n",
				p.LeadBuild, p.LeadStatus, p.LeadAttemptsSinceProgress, p.LeadEvidence)
			if p.LeadEvidenceMissing {
				fmt.Printf("    lead evidence path missing on disk\n")
			}
		}
		if p.LeadWallReason != "" {
			fmt.Printf("    lead wall: %s\n", p.LeadWallReason)
		}
		if p.GapEV > 0 {
			fmt.Printf("    gap demand: EV=%.3f blocked=%d transition=%s -> %s\n", p.GapEV, p.GapBlocked, p.GapFrom, p.GapTo)
		}
		if p.BlockedBy != "" {
			fmt.Printf("    blocked: %s\n", p.BlockedBy)
		}
		if p.Busy {
			fmt.Printf("    busy: true (lead currently leased by another worker)\n")
		}
		if p.CoolingDownSec > 0 {
			fmt.Printf("    cooldown: %ds (lead on its stale backoff; demoted below runnable plans)\n", p.CoolingDownSec)
		}
	}
}

// oneLineTrunc collapses whitespace/newlines and truncates to max runes for compact prompt output.
func oneLineTrunc(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

// oneLineTruncHeadTail keeps the first max runes and the last tail runes of a
// collapsed line, so compact output preserves both the concrete command at the
// start of a lead's next_mutation and its final "Next: ..." instruction.
func oneLineTruncHeadTail(s string, max, tail int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= max || tail <= 0 || tail >= max {
		return oneLineTrunc(s, max)
	}
	return string(r[:max-tail]) + " ... " + string(r[len(r)-tail:])
}
