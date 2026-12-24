package main

import (
	"flag"
	"fmt"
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
	plans := learning.ChainConversionPlansWithBlocks(r.Candidates, templates, blocks)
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
