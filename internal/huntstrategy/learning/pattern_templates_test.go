package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func TestDefaultPatternTemplatesAreComplete(t *testing.T) {
	templates := DefaultPatternTemplates()
	if len(templates) < 10 {
		t.Fatalf("want >=10 built-in exploit pattern templates, got %d", len(templates))
	}
	ids := map[string]bool{}
	for _, tpl := range templates {
		if tpl.ID == "" || tpl.Name == "" {
			t.Fatalf("template missing id/name: %+v", tpl)
		}
		if ids[tpl.ID] {
			t.Fatalf("duplicate template id %q", tpl.ID)
		}
		ids[tpl.ID] = true
		if len(tpl.ConversionSteps) == 0 {
			t.Fatalf("template %q has no conversion steps", tpl.ID)
		}
		if tpl.Oracle == "" {
			t.Fatalf("template %q has no oracle", tpl.ID)
		}
	}
	for _, want := range []string{"device-served-oob-info-leak", "pac-bypass-signed-pointer-reuse", "kernel-rw-to-root-ppl-sptm", "generic-rung-conversion", "generic-capability-conversion"} {
		if !ids[want] {
			t.Fatalf("missing built-in template %q", want)
		}
	}
}

func TestLoadPatternTemplatesRuntimeOverride(t *testing.T) {
	old := DataRoot()
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(old) })
	raw := `{"templates":[{"id":"device-served-oob-info-leak","name":"Override name","conversion_steps":["custom step"],"oracle":"custom oracle"},{"id":"new-template","name":"New template","conversion_steps":["new step"],"oracle":"new oracle"}]}`
	if err := os.WriteFile(filepath.Join(dir, "pattern_templates.json"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	got := LoadPatternTemplates()
	byID := map[string]ExploitPatternTemplate{}
	for _, tpl := range got {
		byID[tpl.ID] = tpl
	}
	if byID["device-served-oob-info-leak"].Name != "Override name" {
		t.Fatalf("runtime override did not replace built-in: %+v", byID["device-served-oob-info-leak"])
	}
	if byID["new-template"].Oracle != "new oracle" {
		t.Fatalf("runtime extension missing: %+v", byID["new-template"])
	}
	if len(got) != len(DefaultPatternTemplates())+1 {
		t.Fatalf("want built-ins + 1 extension, got %d", len(got))
	}
}

func TestLoadPatternTemplatesMalformedFallsBack(t *testing.T) {
	old := DataRoot()
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(old) })
	if err := os.WriteFile(filepath.Join(dir, "pattern_templates.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if len(LoadPatternTemplates()) != len(DefaultPatternTemplates()) {
		t.Fatal("malformed runtime file must fall back to built-in defaults")
	}
}

func TestMatchPatternTemplateRungConversion(t *testing.T) {
	templates := DefaultPatternTemplates()
	node := ChainNode{
		LeadKey: "cd9660-metadata-read", GrantRung: ips.RungArbitraryRead,
		GrantCapability: CapabilityInfoLeak, Delivery: DeliveryDiskImage,
		Requires: PositionUID501, Grants: PositionKernel,
	}
	tpl := MatchPatternTemplate(node, ips.RungPCControl, "", templates)
	if tpl.ID != "arbitrary-read-to-code-exec-pac-gadget" && tpl.ID != "kernel-rw-to-root-ppl-sptm" {
		t.Fatalf("arbitrary-read -> pc-control at kernel matched %q, want a PAC/kernel conversion template", tpl.ID)
	}
}

func TestMatchPatternTemplateCapabilityConversion(t *testing.T) {
	templates := DefaultPatternTemplates()
	node := ChainNode{
		LeadKey: "iconservicesagent-pointer-chase", GrantRung: ips.RungArbitraryRead,
		GrantCapability: CapabilityInfoLeak, Delivery: DeliveryFileOpenHandler,
		Requires: PositionRemoteNetwork, Grants: PositionAppSandbox,
	}
	tpl := MatchPatternTemplate(node, "", string(CapabilityCodeExec), templates)
	if tpl.ID == "" || len(tpl.ConversionSteps) == 0 {
		t.Fatalf("capability conversion matched no usable template: %+v", tpl)
	}
}

func TestChainConversionPlansRanksByEVGain(t *testing.T) {
	templates := DefaultPatternTemplates()
	low := ChainCandidate{
		ID: "low-chain", EV: 0.2, PotentialEV: 0.4, ComposableNow: false,
		Links:       []ChainLink{{ChainNode: ChainNode{LeadKey: "low-lead", GrantRung: ips.RungArbitraryRead, GrantCapability: CapabilityInfoLeak, Delivery: DeliveryXPCMach}}},
		Conversions: []ChainConversion{{Kind: ChainConversionRung, Lead: "low-lead", From: ips.RungArbitraryRead, To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: PositionKernel}},
	}
	high := ChainCandidate{
		ID: "high-chain", EV: 1.0, PotentialEV: 5.0, ComposableNow: false,
		Links:       []ChainLink{{ChainNode: ChainNode{LeadKey: "high-lead", GrantRung: ips.RungArbitraryWrite, GrantCapability: CapabilityMemWrite, Delivery: DeliveryIOKitUserClient}}},
		Conversions: []ChainConversion{{Kind: ChainConversionRung, Lead: "high-lead", From: ips.RungArbitraryWrite, To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: PositionKernel}},
	}
	plans := ChainConversionPlans([]ChainCandidate{low, high}, templates)
	if len(plans) != 2 {
		t.Fatalf("want 2 plans, got %d", len(plans))
	}
	if plans[0].LeadKey != "high-lead" || plans[1].LeadKey != "low-lead" {
		t.Fatalf("plans not ranked by EV gain: %+v", plans)
	}
	if plans[0].EVGain != 4.0 || plans[1].EVGain != 0.2 {
		t.Fatalf("EV gains wrong: %+v", plans)
	}
	for _, p := range plans {
		if p.TemplateID == "" || p.NextExperiment == "" || p.Oracle == "" {
			t.Fatalf("plan missing template/experiment/oracle: %+v", p)
		}
	}
}

func TestChainConversionPlansSkipsComposable(t *testing.T) {
	c := ChainCandidate{
		ID: "done", EV: 1, PotentialEV: 1, ComposableNow: true,
		Conversions: []ChainConversion{{Kind: ChainConversionRung, Lead: "done-lead", From: ips.RungArbitraryRead, To: ips.RungCodeExec, Position: PositionKernel}},
	}
	if plans := ChainConversionPlans([]ChainCandidate{c}, DefaultPatternTemplates()); len(plans) != 0 {
		t.Fatalf("composable chain must not emit conversion plans: %+v", plans)
	}
}

func TestChainConversionPlansWithBlocks(t *testing.T) {
	c := ChainCandidate{
		ID: "blocked-chain", EV: 1, PotentialEV: 5, ComposableNow: false,
		Links:       []ChainLink{{ChainNode: ChainNode{LeadKey: "blocked-lead", GrantRung: ips.RungArbitraryRead, GrantCapability: CapabilityInfoLeak, Delivery: DeliverySyscall}}},
		Conversions: []ChainConversion{{Kind: ChainConversionRung, Lead: "blocked-lead", From: ips.RungArbitraryRead, To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: PositionKernel}},
	}
	blocks := map[string]string{leadRoutingIdentity("blocked-lead"): "escalation-resource-blocker subtype=tart-vm"}
	plans := ChainConversionPlansWithBlocks([]ChainCandidate{c}, DefaultPatternTemplates(), blocks)
	if len(plans) != 1 || plans[0].BlockedBy != "escalation-resource-blocker subtype=tart-vm" {
		t.Fatalf("blocked_by not annotated: %+v", plans)
	}
	// A lead with no block keeps an empty BlockedBy.
	plans2 := ChainConversionPlansWithBlocks([]ChainCandidate{c}, DefaultPatternTemplates(), map[string]string{})
	if len(plans2) != 1 || plans2[0].BlockedBy != "" {
		t.Fatalf("unblocked plan should have empty BlockedBy: %+v", plans2)
	}
}

func TestMatchPatternTemplatePrefersSpecificOverGeneric(t *testing.T) {
	templates := DefaultPatternTemplates()
	// AppleRAID initializeVolumes register-control -> pc-control at kernel must match the specific
	// register-control kernel conversion template, never the catch-all generic template.
	node := ChainNode{
		LeadKey: "appleraid-lvg-initializevolumes-oob-26b118", GrantRung: ips.RungRegisterControl,
		GrantCapability: CapabilityMemWrite, Delivery: DeliveryIOKitUserClient,
		Requires: PositionUID501, Grants: PositionKernel,
	}
	tpl := MatchPatternTemplate(node, ips.RungPCControl, "", templates)
	if tpl.ID != "register-control-to-pc-control-kernel" {
		t.Fatalf("register-control -> pc-control at kernel matched %q, want register-control-to-pc-control-kernel", tpl.ID)
	}
	// A userland daemon register-control lead matches the userland variant.
	userland := ChainNode{
		LeadKey: "com-apple-streamingunzipservice-memory-safety-codec-resumption", GrantRung: ips.RungRegisterControl,
		GrantCapability: CapabilityMemWrite, Delivery: DeliveryXPCMach,
		Requires: PositionBrowserRenderer, Grants: PositionOtherUIDDaemon,
	}
	tpl = MatchPatternTemplate(userland, ips.RungPCControl, "", templates)
	if tpl.ID != "register-control-to-pc-control-userland" {
		t.Fatalf("register-control -> pc-control at daemon matched %q, want register-control-to-pc-control-userland", tpl.ID)
	}
	// A mem-read -> code-exec capability conversion matches the info-leak pivot template, not the
	// rung generic (wrong kind).
	capNode := ChainNode{
		LeadKey: "coreui-pointer-chase", GrantRung: ips.RungArbitraryRead,
		GrantCapability: CapabilityMemRead, Delivery: DeliveryXPCMach,
		Requires: PositionAppSandbox, Grants: PositionAppSandbox,
	}
	tpl = MatchPatternTemplate(capNode, "", string(CapabilityCodeExec), templates)
	if tpl.ID != "info-leak-to-code-exec-pivot" {
		t.Fatalf("mem-read -> code-exec matched %q, want info-leak-to-code-exec-pivot", tpl.ID)
	}
}

func TestMatchPatternTemplateFallbackByConversionKind(t *testing.T) {
	templates := DefaultPatternTemplates()
	// Unknown capability target falls back to the capability generic, not the rung generic.
	node := ChainNode{LeadKey: "unknown-cap-lead"}
	tpl := MatchPatternTemplate(node, "", "weird-capability", templates)
	if tpl.ID != "generic-capability-conversion" {
		t.Fatalf("unknown capability conversion matched %q, want generic-capability-conversion", tpl.ID)
	}
	// Unknown rung target falls back to the rung generic.
	tpl = MatchPatternTemplate(node, "weird-rung", "", templates)
	if tpl.ID != "generic-rung-conversion" {
		t.Fatalf("unknown rung conversion matched %q, want generic-rung-conversion", tpl.ID)
	}
}

func TestAnnotateConversionPlansWithLeads(t *testing.T) {
	c := ChainCandidate{
		ID: "annotated-chain", EV: 1, PotentialEV: 5, ComposableNow: false,
		Links:       []ChainLink{{ChainNode: ChainNode{LeadKey: "annotated-lead", GrantRung: ips.RungRegisterControl, GrantCapability: CapabilityMemWrite, Delivery: DeliveryIOKitUserClient, Requires: PositionUID501, Grants: PositionKernel}}},
		Conversions: []ChainConversion{{Kind: ChainConversionRung, Lead: "annotated-lead", From: ips.RungRegisterControl, To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: PositionKernel}},
	}
	plans := ChainConversionPlans([]ChainCandidate{c}, DefaultPatternTemplates())
	if len(plans) != 1 {
		t.Fatalf("want 1 plan, got %d", len(plans))
	}
	escs := map[string]Escalation{
		"annotated-lead": {
			LeadKey: "annotated-lead", Build: "27.3/26C5056a", Status: StatusOpen,
			Evidence: "work/verify-vm-evidence/nonexistent.panic", AttemptsSinceProgress: 8,
			NextMutation: "heap-groom: 8192B kalloc_type zone, attach stage stalled",
			WallReason:   "base-specific panic",
		},
	}
	got := AnnotateConversionPlansWithLeads(plans, escs)
	p := got[0]
	if p.LeadBuild != "27.3/26C5056a" || p.LeadStatus != string(StatusOpen) || p.LeadAttemptsSinceProgress != 8 {
		t.Fatalf("lead context not attached: %+v", p)
	}
	if p.LeadEvidence != "work/verify-vm-evidence/nonexistent.panic" || !p.LeadEvidenceMissing {
		t.Fatalf("lead evidence/missing not attached: %+v", p)
	}
	if p.LeadWallReason != "base-specific panic" {
		t.Fatalf("lead wall reason not attached: %+v", p)
	}
	if !strings.Contains(p.NextExperiment, "lead next mutation: heap-groom: 8192B kalloc_type zone, attach stage stalled") {
		t.Fatalf("next mutation not appended to NextExperiment: %q", p.NextExperiment)
	}
	// A plan whose lead has no escalation keeps empty lead context.
	got2 := AnnotateConversionPlansWithLeads(plans, map[string]Escalation{})
	if got2[0].LeadBuild != "" || got2[0].LeadNextMutation != "" {
		t.Fatalf("unmatched lead should keep empty context: %+v", got2[0])
	}
}

func TestAnnotateConversionPlansWithGapDemand(t *testing.T) {
	plans := []ChainConversionPlan{
		{LeadKey: "gap-lead", EVGain: 0.6, Position: PositionAppSandbox},
		{LeadKey: "no-gap-lead", EVGain: 3.0, Position: PositionKernel},
	}
	escs := map[string]Escalation{
		"gap-lead":    {LeadKey: "gap-lead", Requires: PositionRemoteNetwork, Grants: PositionAppSandbox},
		"no-gap-lead": {LeadKey: "no-gap-lead", Requires: PositionUID501, Grants: PositionKernel},
	}
	gaps := []ChainGap{
		{From: PositionRemoteNetwork, To: PositionAppSandbox, EV: 26.4, BlockedChains: 16},
		{From: PositionRemoteNetwork, To: PositionAppSandbox, EV: 10.9, BlockedChains: 6},
	}
	got := AnnotateConversionPlansWithGapDemand(plans, escs, gaps)
	if got[0].GapEV != 37.3 || got[0].GapBlocked != 22 || got[0].GapFrom != string(PositionRemoteNetwork) || got[0].GapTo != string(PositionAppSandbox) {
		t.Fatalf("gap demand not attached: %+v", got[0])
	}
	if got[1].GapEV != 0 || got[1].GapBlocked != 0 {
		t.Fatalf("unmatched lead should have zero gap demand: %+v", got[1])
	}
	// Input plans must not be mutated.
	if plans[0].GapEV != 0 {
		t.Fatalf("input plan mutated: %+v", plans[0])
	}
}

func TestGapFillConversionPlans(t *testing.T) {
	templates := DefaultPatternTemplates()
	artifactLead := ChainGapLead{
		LeadKey: "webkit-videoframe", Stage: string(StageArtifact), Status: string(StatusOpen),
		GrantRung: ips.RungArbitraryRead, GrantCapability: string(CapabilityInfoLeak),
		ComponentClass: "com.apple.WebKit.WebContent",
	}
	boundaryLead := ChainGapLead{
		LeadKey: "webkit-bindings-gc", Stage: string(StageBoundary), Status: string(StatusOpen),
		ComponentClass: "com.apple.WebKit.WebContent",
	}
	escs := map[string]Escalation{
		"webkit-videoframe": {
			LeadKey: "webkit-videoframe", Requires: PositionRemoteNetwork, Grants: PositionBrowserRenderer,
			GrantRung: ips.RungArbitraryRead, GrantCapability: string(CapabilityInfoLeak),
			ComponentClass: "com.apple.WebKit.WebContent", Delivery: string(DeliveryXPCMach),
			Surface: "WebKit video frame copyTo fractional rect",
		},
		"webkit-bindings-gc": {
			LeadKey: "webkit-bindings-gc", Requires: PositionRemoteNetwork, Grants: PositionBrowserRenderer,
			ComponentClass: "com.apple.WebKit.WebContent", Delivery: string(DeliveryXPCMach),
			Surface: "JavaScriptCore bindings GC marker UAF",
		},
	}
	gaps := []ChainGap{
		{From: PositionRemoteNetwork, To: PositionBrowserRenderer, EV: 1.5, BlockedChains: 1, OpenLeads: []ChainGapLead{artifactLead, boundaryLead}},
		{From: PositionRemoteNetwork, To: PositionBrowserRenderer, EV: 1.354, BlockedChains: 1, OpenLeads: []ChainGapLead{artifactLead}},
		// The artifact lead also fills a higher-EV transition; the plan should price that one.
		{From: PositionRemoteNetwork, To: PositionUID501, EV: 5.0, BlockedChains: 3, OpenLeads: []ChainGapLead{artifactLead}},
	}
	got := GapFillConversionPlans(gaps, escs, templates, 1)
	if len(got) != 2 {
		t.Fatalf("want 2 gap-fill plans (one per lead), got %d: %+v", len(got), got)
	}
	byLead := map[string]ChainConversionPlan{}
	for _, p := range got {
		byLead[p.LeadKey] = p
	}
	art := byLead["webkit-videoframe"]
	if art.Kind != ChainConversionRung || art.From != ips.RungArbitraryRead || art.To != ips.RungPCControl+"/"+ips.RungCodeExec {
		t.Fatalf("artifact lead should get rung conversion, got %+v", art)
	}
	if art.Position != PositionUID501 || art.EVGain != 5.0 || art.GapEV != 5.0 || art.GapBlocked != 3 || art.GapTo != string(PositionUID501) {
		t.Fatalf("artifact lead should be priced at its highest-EV transition, got %+v", art)
	}
	if art.TemplateID == "" || art.NextExperiment == "" {
		t.Fatalf("artifact lead plan missing template/next: %+v", art)
	}
	bnd := byLead["webkit-bindings-gc"]
	if bnd.Kind != ChainConversionCapability || bnd.From != string(CapabilityUnknown) || bnd.To != string(CapabilityCodeExec) {
		t.Fatalf("boundary lead should get capability conversion, got %+v", bnd)
	}
	if bnd.Position != PositionBrowserRenderer || bnd.EVGain != 2.854 || bnd.GapEV != 2.854 || bnd.GapBlocked != 2 || bnd.GapFrom != string(PositionRemoteNetwork) || bnd.GapTo != string(PositionBrowserRenderer) {
		t.Fatalf("boundary lead gap demand wrong: %+v", bnd)
	}
	if bnd.TemplateID == "" || bnd.NextExperiment == "" {
		t.Fatalf("boundary lead plan missing template/next: %+v", bnd)
	}
	// A lead absent from escs still gets a plan from its ChainGapLead fields.
	orphan := ChainGapLead{LeadKey: "orphan-lead", GrantRung: ips.RungArbitraryRead, GrantCapability: string(CapabilityInfoLeak)}
	got2 := GapFillConversionPlans([]ChainGap{{From: PositionRemoteNetwork, To: PositionUID501, EV: 1.0, BlockedChains: 1, OpenLeads: []ChainGapLead{orphan}}}, map[string]Escalation{}, templates, 1)
	if len(got2) != 1 || got2[0].LeadKey != "orphan-lead" || got2[0].Kind != ChainConversionRung || got2[0].Position != PositionUID501 {
		t.Fatalf("orphan lead plan wrong: %+v", got2)
	}
}

func TestAnnotateConversionPlansWithGapDemandMatchesConversionGap(t *testing.T) {
	plans := []ChainConversionPlan{
		{LeadKey: "kernel-register", Kind: ChainConversionRung, From: "register-control",
			To: "pc-control/code-exec", Position: PositionKernel, EVGain: 3.0},
		{LeadKey: "kernel-read", Kind: ChainConversionRung, From: "arbitrary-read",
			To: "pc-control/code-exec", Position: PositionKernel, EVGain: 1.0},
	}
	escs := map[string]Escalation{
		"kernel-register": {LeadKey: "kernel-register", Requires: PositionUID501, Grants: PositionKernel, GrantRung: "register-control"},
		"kernel-read":     {LeadKey: "kernel-read", Requires: PositionUID501, Grants: PositionKernel, GrantRung: "arbitrary-read"},
	}
	gaps := []ChainGap{
		{From: PositionKernel, To: PositionKernel, Kind: ChainConversionRung,
			Convert: "register-control -> pc-control/code-exec @ kernel", EV: 84.2, BlockedChains: 33},
		{From: PositionUID501, To: PositionKernel, EV: 11.35, BlockedChains: 8},
	}
	got := AnnotateConversionPlansWithGapDemand(plans, escs, gaps)
	if got[0].GapEV != 84.2 || got[0].GapBlocked != 33 ||
		got[0].GapFrom != "register-control" || got[0].GapTo != "pc-control/code-exec" {
		t.Fatalf("conversion gap demand not attached: %+v", got[0])
	}
	if got[1].GapEV != 11.35 || got[1].GapBlocked != 8 ||
		got[1].GapFrom != string(PositionUID501) || got[1].GapTo != string(PositionKernel) {
		t.Fatalf("position gap fallback not attached: %+v", got[1])
	}
}
