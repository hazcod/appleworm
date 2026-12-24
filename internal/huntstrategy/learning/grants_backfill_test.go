package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func writeEscalationFixture(t *testing.T, rows map[string]Escalation) string {
	t.Helper()
	old := DataRoot()
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(old) })
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(filepath.Join(dir, "escalations.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBackfillEscalationGrantsFromVictim(t *testing.T) {
	rows := map[string]Escalation{
		"kernel-lead": {LeadKey: "kernel-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
		"root-lead":   {LeadKey: "root-lead", ComponentClass: "mediaremoted (root LaunchDaemon, pid 100)", Requires: PositionAppSandbox, Grants: PositionUnknown, Stage: StageArtifact, Status: StatusOpen},
		"role-lead":   {LeadKey: "role-lead", ComponentClass: "com.apple.StreamingUnzipService", Requires: PositionAppSandbox, Grants: PositionUnknown, Stage: StageControl, Status: StatusOpen},
		"uid501-lead": {LeadKey: "uid501-lead", ComponentClass: "photolibraryd", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
		"browser-lead": {LeadKey: "browser-lead", ComponentClass: "com.apple.WebKit.WebContent", Requires: PositionRemoteNetwork, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
		"icon-lead":   {LeadKey: "icon-lead", ComponentClass: "iconservicesagent", Requires: PositionAppSandbox, Grants: PositionUnknown, Stage: StageArtifact, Status: StatusOpen},
		"office-lead": {LeadKey: "office-lead", ComponentClass: "OfficeThumbnailExtension", Requires: PositionAppSandbox, Grants: PositionUnknown, Stage: StageArtifact, Status: StatusOpen},
		"office-uid":  {LeadKey: "office-uid", ComponentClass: "OfficeThumbnailExtension", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
		"sip-lead":    {LeadKey: "sip-lead", ComponentClass: "kernel_task-apfs", Boundary: "uid0 -> SIP-restricted inode (rootless)", Requires: PositionRoot, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
		"typed-lead":  {LeadKey: "typed-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionKernel, Stage: StagePrimitive, Status: StatusOpen},
		"walled-lead": {LeadKey: "walled-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusWalled},
		"boundary-lead": {LeadKey: "boundary-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, Stage: StageBoundary, Status: StatusOpen},
	}
	writeEscalationFixture(t, rows)
	rep := BackfillEscalationGrants(false)
	if rep.Filled != 9 {
		t.Fatalf("want 9 filled grants, got %+v", rep)
	}
	got := readEscalations()
	want := map[string]Position{
		"kernel-lead": PositionKernel, "root-lead": PositionRoot, "role-lead": PositionOtherUIDDaemon,
		"uid501-lead": PositionUID501, "browser-lead": PositionBrowserRenderer, "icon-lead": PositionAppSandbox,
		"office-lead": PositionAppSandbox, "office-uid": PositionUID501, "sip-lead": PositionRootSIPProtected,
	}
	for key, pos := range want {
		if got[key].Grants != pos {
			t.Fatalf("%s grants=%q want %q", key, got[key].Grants, pos)
		}
	}
	if got["typed-lead"].Grants != PositionKernel {
		t.Fatalf("hunter-typed grant must not be overwritten")
	}
	if got["walled-lead"].Grants != PositionUnknown {
		t.Fatalf("walled row must not be touched")
	}
	if got["boundary-lead"].Grants != PositionUnknown {
		t.Fatalf("boundary-stage row must not be touched")
	}
	// Idempotent: a second pass fills nothing.
	if rep2 := BackfillEscalationGrants(false); rep2.Filled != 0 {
		t.Fatalf("second pass must be idempotent, filled %d", rep2.Filled)
	}
}

func TestBackfillEscalationGrantsDryRunWritesNothing(t *testing.T) {
	rows := map[string]Escalation{
		"kernel-lead": {LeadKey: "kernel-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
	}
	dir := writeEscalationFixture(t, rows)
	rep := BackfillEscalationGrants(true)
	if rep.Filled != 1 {
		t.Fatalf("dry run should report 1 fillable row, got %+v", rep)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "escalations.json"))
	var after map[string]Escalation
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if after["kernel-lead"].Grants != PositionUnknown {
		t.Fatalf("dry run modified the ledger: %q", after["kernel-lead"].Grants)
	}
}

func TestBackfillEscalationGrantsLeavesAmbiguousUnknown(t *testing.T) {
	rows := map[string]Escalation{
		"ambiguous": {LeadKey: "ambiguous", ComponentClass: "some unknown helper", Boundary: "attacker -> mystery", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen},
	}
	writeEscalationFixture(t, rows)
	rep := BackfillEscalationGrants(false)
	if rep.Filled != 0 || rep.Unknown != 1 {
		t.Fatalf("ambiguous victim must stay unknown: %+v", rep)
	}
	if got := readEscalations()["ambiguous"].Grants; got != PositionUnknown {
		t.Fatalf("ambiguous grants=%q want unknown", got)
	}
}

func TestBackfillEscalationGrantsDoesNotOverwriteHunterProvenance(t *testing.T) {
	rows := map[string]Escalation{
		"hunter-row": {LeadKey: "hunter-row", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, Stage: StagePrimitive, Status: StatusOpen, PositionProvenance: PositionProvenanceHunter},
	}
	writeEscalationFixture(t, rows)
	BackfillEscalationGrants(false)
	got := readEscalations()["hunter-row"]
	if got.Grants != PositionKernel {
		t.Fatalf("hunter row grants=%q want kernel", got.Grants)
	}
	if got.PositionProvenance != PositionProvenanceHunter {
		t.Fatalf("hunter provenance must be preserved, got %q", got.PositionProvenance)
	}
}

// Ensure the grants backfill does not disturb the crash-grant floor invariant.
func TestBackfillEscalationGrantsKeepsCrashRungFloor(t *testing.T) {
	rows := map[string]Escalation{
		"crash-lead": {LeadKey: "crash-lead", ComponentClass: "kernel", Requires: PositionUID501, Grants: PositionUnknown, GrantRung: ips.RungRegisterControl, GrantRungSource: GrantRungSourceCrash, Stage: StagePrimitive, Status: StatusOpen},
	}
	writeEscalationFixture(t, rows)
	BackfillEscalationGrants(false)
	got := readEscalations()["crash-lead"]
	if got.Grants != PositionKernel || got.GrantRung != ips.RungRegisterControl || got.GrantRungSource != GrantRungSourceCrash {
		t.Fatalf("crash row changed unexpectedly: %+v", got)
	}
}
