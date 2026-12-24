package learning

import (
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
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
// parseGapConvert splits a conversion gap's Convert string ("from -> to @ position")
// into its conversion source, target, and position. Position gaps and partner gaps
// carry no such Convert string and return ok=false.
func parseGapConvert(convert string) (from, to, pos string, ok bool) {
	a, rest, found := strings.Cut(convert, " -> ")
	if !found {
		return "", "", "", false
	}
	b, pos, found := strings.Cut(rest, " @ ")
	if !found {
		return "", "", "", false
	}
	return strings.TrimSpace(a), strings.TrimSpace(b), strings.TrimSpace(pos), true
}

// gapLeadCandidate keeps the lead's Requires/Grants transition alongside the public
// ChainGapLead so conversion gaps can match on Grants + GrantRung/GrantCapability.
type gapLeadCandidate struct {
	lead   ChainGapLead
	req    string
	grants string
}

// chainGapLeadFills reports whether an open lead can fill the gap. Position and partner
// gaps match on the lead's Requires -> Grants transition. Conversion gaps (rung or
// capability) match on the lead granting the gap's position and holding the conversion's
// source rung/capability: a register-control -> pc-control/code-exec @ kernel gap is filled
// by a register-control lead granting kernel, not by any kernel -> kernel boundary lead.
func chainGapLeadFills(g ChainGap, c gapLeadCandidate) bool {
	switch g.Kind {
	case ChainConversionRung:
		from, _, pos, ok := parseGapConvert(g.Convert)
		if !ok {
			return false
		}
		if c.grants != pos {
			return false
		}
		return ips.NormalizeRung(from) == ips.NormalizeRung(c.lead.GrantRung)
	case ChainConversionCapability:
		from, _, pos, ok := parseGapConvert(g.Convert)
		if !ok {
			return false
		}
		if c.grants != pos {
			return false
		}
		return capLabel(Capability(c.lead.GrantCapability)) == from
	default:
		return c.req == string(g.From) && c.grants == string(g.To)
	}
}

func AnnotateChainGapsWithLeads(gaps []ChainGap, escs []Escalation) []ChainGap {
	out := make([]ChainGap, len(gaps))
	copy(out, gaps)
	all := make([]gapLeadCandidate, 0, len(escs))
	for _, e := range escs {
		if e.Status != StatusOpen {
			continue
		}
		req := strings.TrimSpace(string(e.Requires))
		gr := strings.TrimSpace(string(e.Grants))
		if req == "" || gr == "" {
			continue
		}
		all = append(all, gapLeadCandidate{
			lead: ChainGapLead{
				LeadKey:         e.LeadKey,
				Stage:           string(e.Stage),
				Status:          string(e.Status),
				GrantRung:       e.GrantRung,
				GrantCapability: string(e.GrantCapability),
				ComponentClass:  e.ComponentClass,
				NextMutation:    truncateOneLine(e.NextMutation, 400),
			},
			req:    req,
			grants: gr,
		})
	}
	for i := range out {
		eligible := make([]ChainGapLead, 0, len(all))
		for _, c := range all {
			if !chainGapLeadFills(out[i], c) {
				continue
			}
			if out[i].VictimContext != "" && c.lead.ComponentClass != "" &&
				strings.EqualFold(c.lead.ComponentClass, out[i].VictimContext) {
				continue
			}
			eligible = append(eligible, c.lead)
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
