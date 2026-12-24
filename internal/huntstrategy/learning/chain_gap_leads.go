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
// Requires/Grants match each gap's From/To transition. Leads are sorted by stage
// progress (highest first), then by lead key, and capped at ChainGapLeadLimit.
// Input gaps and escalations are not mutated.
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
			NextMutation:    truncateOneLine(e.NextMutation, 400),
		})
	}
	for k := range byTransition {
		ls := byTransition[k]
		sort.SliceStable(ls, func(i, j int) bool {
			ri, rj := chainGapStageRank(ls[i].Stage), chainGapStageRank(ls[j].Stage)
			if ri != rj {
				return ri > rj
			}
			return ls[i].LeadKey < ls[j].LeadKey
		})
		if len(ls) > ChainGapLeadLimit {
			ls = ls[:ChainGapLeadLimit]
		}
		byTransition[k] = ls
	}
	for i := range out {
		key := string(out[i].From) + ">" + string(out[i].To)
		if ls := byTransition[key]; len(ls) > 0 {
			out[i].OpenLeads = ls
		}
	}
	return out
}
