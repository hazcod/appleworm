package learning

import (
	"sort"
	"strings"
)

// ChainGapLead is an open escalation lead whose Requires/Grants match a ChainGap's
// missing transition. It tells the hunter which live lead could fill the gap and
// what concrete experiment it owes next.
type ChainGapLead struct {
	LeadKey         string `json:"lead_key"`
	Stage           string `json:"stage,omitempty"`
	Status          string `json:"status,omitempty"`
	GrantRung       string `json:"grant_rung,omitempty"`
	GrantCapability string `json:"grant_capability,omitempty"`
	ComponentClass  string `json:"component_class,omitempty"`
	NextMutation    string `json:"next_mutation,omitempty"`
}

// ChainGapLeadLimit caps the number of leads attached to one gap so JSON and compact
// output stay readable; the highest-stage leads are kept.
const ChainGapLeadLimit = 5

func chainGapStageRank(stage string) int {
	switch Stage(strings.ToLower(strings.TrimSpace(stage))) {
	case StageRCE:
		return 6
	case StagePC:
		return 5
	case StageFlag:
		return 4
	case StageControl:
		return 3
	case StageArtifact:
		return 2
	case StagePrimitive:
		return 1
	case StageBoundary:
		return 0
	}
	return -1
}

func truncateOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

// AnnotateChainGapsWithLeads copies gaps and attaches open escalation leads whose
// Requires/Grants match each gap's From/To transition. A lead that shares the gap's
// victim component class is skipped: the chain composer refuses same-component hops
// (chainSameComponent), so such a lead cannot actually serve as the missing predecessor.
// Leads are sorted by stage progress (highest first), then by lead key, and capped at
// ChainGapLeadLimit. Input gaps and escalations are not mutated.
func AnnotateChainGapsWithLeads(gaps []ChainGap, escs []Escalation) []ChainGap {
	out := make([]ChainGap, len(gaps))
	copy(out, gaps)
	byTransition := map[string][]ChainGapLead{}
	for _, e := range escs {
		if e.Status != StatusOpen {
			continue
		}
		req := strings.TrimSpace(string(e.Requires))
		gr := strings.TrimSpace(string(e.Grants))
		if req == "" || gr == "" {
			continue
		}
		key := req + ">" + gr
		byTransition[key] = append(byTransition[key], ChainGapLead{
			LeadKey:         e.LeadKey,
			Stage:           string(e.Stage),
			Status:          string(e.Status),
			GrantRung:       e.GrantRung,
			GrantCapability: string(e.GrantCapability),
			ComponentClass:  e.ComponentClass,
			NextMutation:    truncateOneLine(e.NextMutation, 400),
		})
	}
	for i := range out {
		key := string(out[i].From) + ">" + string(out[i].To)
		ls := byTransition[key]
		if len(ls) == 0 {
			continue
		}
		eligible := make([]ChainGapLead, 0, len(ls))
		for _, l := range ls {
			if out[i].VictimContext != "" && l.ComponentClass != "" &&
				strings.EqualFold(l.ComponentClass, out[i].VictimContext) {
				continue
			}
			eligible = append(eligible, l)
		}
		sort.SliceStable(eligible, func(a, b int) bool {
			ra, rb := chainGapStageRank(eligible[a].Stage), chainGapStageRank(eligible[b].Stage)
			if ra != rb {
				return ra > rb
			}
			return eligible[a].LeadKey < eligible[b].LeadKey
		})
		if len(eligible) > ChainGapLeadLimit {
			eligible = eligible[:ChainGapLeadLimit]
		}
		if len(eligible) > 0 {
			out[i].OpenLeads = eligible
		}
	}
	return out
}
